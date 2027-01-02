@echo off
:: A real variable named ERRORLEVEL would be read in place of every exit code below.
set "ERRORLEVEL="
:: THE PROFILE FOLDERS ARE LOOKED AT BEFORE POWERSHELL IS FIRST STARTED.
:: PowerShell opens what USERPROFILE and LOCALAPPDATA name as it starts,
:: before the first line of any tool runs, and both are this window's own
:: values: set to a network path, every PowerShell start of this audit would
:: connect to that computer and offer it this account's sign-in. So cmd
:: looks first, by itself: a value is plain when it is a drive-letter path
:: and "net use" answers for the letter with exit code 2 (0 is a mapped
:: drive; the code is the same in any language, and any other code, such
:: as net.exe not being allowed to run, is not taken as an answer). Nothing
:: is opened to decide this. A value that holds a double quote is not
:: plain either: lines further down write these two values between quotes.
:: When either
:: value is not plain, the two starts below are given the SYSTEM account's
:: profile folder in their place, and tools\profile_guard.ps1 decides what
:: the run uses (see the profile-folder check below). No goto up to the
:: line-ending check: a copy with Unix line endings loses its labels.
set "_DZ_PQ="
setlocal EnableDelayedExpansion
set "_DZ_PK="
for %%V in (USERPROFILE LOCALAPPDATA) do (
    set "_DZ_PV=!%%V!"
    set "_DZ_PB=1"
    set "_DZ_PW="
    if defined _DZ_PV if "!_DZ_PV:~1,2!"==":\" for %%L in (A B C D E F G H I J K L M N O P Q R S T U V W X Y Z) do if /i "!_DZ_PV:~0,1!"=="%%L" (
        "%SystemRoot%\System32\net.exe" use %%L: <nul >nul 2>&1
        if errorlevel 2 if not errorlevel 3 set "_DZ_PB="
    )
    if defined _DZ_PV set "_DZ_PW=!_DZ_PV:"=!"
    if defined _DZ_PV if not "!_DZ_PW!"=="!_DZ_PV!" set "_DZ_PB=1"
    if defined _DZ_PB set "_DZ_PK=1"
)
endlocal & set "_DZ_PQ=%_DZ_PK%"
:: A copy of this file with Unix line endings (an older GitHub "Download ZIP",
:: or one edited by hand) loses goto labels in cmd.exe -- the 2026-10-24
:: second-machine run died at INIT 8 with "cannot find the batch label".
:: So stop here, before the first goto, and say why. Nothing is written.
:: PowerShell itself uses the temporary folder as it starts, and that folder
:: has not been checked yet (see the temporary-folder check below), so this
:: one start is given the Windows temporary folder.
set "DZ_SELF=%~f0"
setlocal
if defined _DZ_PQ set "USERPROFILE=%SystemRoot%\System32\config\systemprofile"
if defined _DZ_PQ set "LOCALAPPDATA=%SystemRoot%\System32\config\systemprofile\AppData\Local"
set "TEMP=%SystemRoot%\Temp"
set "TMP=%SystemRoot%\Temp"
powershell -NoProfile -NonInteractive -Command "$t = [IO.File]::ReadAllText($env:DZ_SELF); if ($t.Replace([string][char]13 + [char]10, '').IndexOf([char]10) -ge 0) { exit 9 }" >nul 2>&1
endlocal & set "DZ_EOLRC=%errorlevel%"
set "DZ_SELF="
if "%DZ_EOLRC%"=="9" echo [FATAL] This copy of %~nx0 has Unix ^(LF-only^) line endings; cmd.exe cannot run it reliably -- it stops with "The system cannot find the batch label specified". Nothing was audited and nothing was changed. Get a fresh copy ^(the repository now stores Windows line endings^), or carry the tool on a stick made by tools\make_usb_stick.ps1.
if "%DZ_EOLRC%"=="9" exit /b 1
set "DZ_EOLRC="
:: -------------------- Console-output capture (closes #92) --------------------
:: Self-re-exec via PowerShell Tee-Object so the script's full stdout/stderr
:: lands in C:\SecurityAudit\AuditConsole_<TS>.log alongside the report. When
:: the script crashes mid-run, this log is the only place the error message
:: survives -- otherwise it's gone with the console window.
::
:: Skips re-exec for:
::   - DOZE_TEED already set (child guard against infinite loop)
::   - help variants (no point capturing help text)
::   - any arg == -noConsoleLog (opt-out; CI / scripted invocations)
::   - missing powershell.exe (would cause silent broken-pipe failure)
::
:: Exports DOZE_LOG_TS so the child block at the TIMESTAMP computation reuses
:: the same value for SecurityReport / ChangeLog / Undo filenames -- all
:: artifacts from one run share a single <TS>. (closes #94)
::
:: Captures the child's EXIT_CODE via DOZE_EXIT_FILE so the parent's exit /b
:: reflects the audit's real exit code, not Tee-Object's (which is always 0).
:: (closes #96)
::
:: Cleans up DOZE_TEED / DOZE_LOG_TS / DOZE_CONSOLE_LOG / DOZE_EXIT_FILE from
:: the parent shell env on the way out so a second run in the same CMD window
:: starts fresh. (closes #95)
::
:: NOTE: must run BEFORE setlocal so these env vars live in the parent process
:: env and are inherited by the PowerShell-spawned child cmd.
:: THE CHILD GUARD IS TRUSTED ONLY WITH THE CHILD TOKEN. The wrapper below
:: runs in the person's own Command Prompt and clears DOZE_* only after its
:: child returns, so a Ctrl+C answered "Terminate batch job? Y" leaves them set
:: in that window. The next audit there then skipped its console capture, took
:: the old run's timestamp, and recreated its ChangeLog_ and Undo_ files with
:: ">" -- erasing the interrupted run's record of what it changed and how to
:: undo it. The wrapper passes -dzTeeChild to the child it starts, and the
:: argument parse ignores it; without that token every DOZE_* variable is a
:: leftover, and is cleared.
set "_DZ_TEE_CHILD="
set "_DZ_STALE="
for %%a in (%*) do if /i "%%~a"=="-dzTeeChild" set "_DZ_TEE_CHILD=1"
if not defined _DZ_TEE_CHILD for %%v in (DOZE_TEED DOZE_LOG_TS DOZE_CONSOLE_LOG DOZE_LOG_DIR DOZE_EXIT_FILE) do if defined %%v (
    set "_DZ_STALE=1"
    set "%%v="
)
if defined _DZ_STALE echo  [*] Console-log settings left behind by an interrupted audit in this window were cleared; this run starts fresh.
set "_DZ_TEE_CHILD="
set "_DZ_STALE="
if defined DOZE_TEED goto :_console_log_done
:: THE PROFILE-FOLDER CHECK. cmd refused USERPROFILE or LOCALAPPDATA at the
:: top of this file (not a plain drive-letter path, or on a mapped drive).
:: tools\profile_guard.ps1 is started with the SYSTEM account's profile
:: folder in their place (always there, and only administrators can write
:: to it: PowerShell makes a profile folder that is missing and reads its
:: module folder from below it) and is handed the two values, and two
:: candidates, under other names. It accepts a candidate only when that IS
:: the folder Windows itself records for this account, on a local drive.
:: Its answer is the exit code: 70 says both values are folders on this PC
:: after all (cmd refuses some local spellings, and refuses everything
:: where net.exe may not run) and nothing is changed; 71 or 72 (the value was not a plain folder
:: on this PC) and 81 or 82 (it named a drive or folder that is not there)
:: say which candidate to use for the rest of the run; anything else, and
:: nothing is audited. The child of the console-log wrapper skips this
:: and inherits the folders and the answer; with no answer inherited, the
:: report says the check was not performed. The values are copied with delayed expansion, so
:: a quote or an ampersand in one is not read as part of a command HERE
:: (the rest of this file writes environment text into its lines as
:: batch files do; this check closes the profile folders, not that); the
:: tool answers 74 when a candidate holds a quote, so the four lines below
:: that write a candidate are reached only when neither does.
if defined _DZ_PQ goto :_dz_pg_run
set "DZ_PROF_STATE=ok"
goto :_dz_pg_done
:_dz_pg_run
set "DZ_PROF_STATE=DZ_NOPROFGUARD"
set "_DZ_PGRC="
if not exist "%~dp0tools\profile_guard.ps1" goto :_dz_pg_stop
setlocal EnableDelayedExpansion
set "DZ_PG_USERPROFILE=!USERPROFILE!"
set "DZ_PG_LOCALAPPDATA=!LOCALAPPDATA!"
set "DZ_PG_C1=!SystemDrive!\Users\!USERNAME!"
set "DZ_PG_C2=!HOMEDRIVE!!HOMEPATH!"
setlocal DisableDelayedExpansion
set "USERPROFILE=%SystemRoot%\System32\config\systemprofile"
set "LOCALAPPDATA=%SystemRoot%\System32\config\systemprofile\AppData\Local"
set "TEMP=%SystemRoot%\Temp"
set "TMP=%SystemRoot%\Temp"
set "ERRORLEVEL="
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tools\profile_guard.ps1" 2>nul
endlocal & endlocal & set "_DZ_PGRC=%errorlevel%"
if "%_DZ_PGRC%"=="70" set "DZ_PROF_STATE=ok"
if "%_DZ_PGRC%"=="71" set "DZ_PROF_STATE=remote"
if "%_DZ_PGRC%"=="72" set "DZ_PROF_STATE=remote"
if "%_DZ_PGRC%"=="81" set "DZ_PROF_STATE=missing"
if "%_DZ_PGRC%"=="82" set "DZ_PROF_STATE=missing"
if "%DZ_PROF_STATE%"=="DZ_NOPROFGUARD" goto :_dz_pg_stop
if "%_DZ_PGRC%"=="70" set "_DZ_PGRC=" & goto :_dz_pg_done
if "%_DZ_PGRC%"=="71" set "USERPROFILE=%SystemDrive%\Users\%USERNAME%"
if "%_DZ_PGRC%"=="81" set "USERPROFILE=%SystemDrive%\Users\%USERNAME%"
if "%_DZ_PGRC%"=="72" set "USERPROFILE=%HOMEDRIVE%%HOMEPATH%"
if "%_DZ_PGRC%"=="82" set "USERPROFILE=%HOMEDRIVE%%HOMEPATH%"
set "LOCALAPPDATA=%USERPROFILE%\AppData\Local"
set "_DZ_PGRC="
goto :_dz_pg_done
:_dz_pg_stop
if "%_DZ_PGRC%"=="74" goto :_dz_pg_stop_said
echo.
echo  [!!] This window's USERPROFILE or LOCALAPPDATA could not be confirmed as a plain folder
echo       on this PC, and the check that decides what to use gave no answer. On a PC that
echo       does not allow net.exe or unsigned scripts to run, that is the likely reason.
echo       The audit's own start would open what these name, so the audit did not go on.
echo       WHAT TO DO: open a new Command Prompt from the Start menu and run the audit there.
echo       If the same message appears, this PC's own rules stop the audit from running.
echo.
:_dz_pg_stop_said
set "_DZ_PGRC="
set "_DZ_PQ="
set "DZ_PROF_STATE="
echo  [STOP] Nothing was audited.
exit /b 1
:_dz_pg_done
set "_DZ_PQ="
if /i "%~1"=="-help"      goto :_console_log_done
if /i "%~1"=="-h"         goto :_console_log_done
if /i "%~1"=="--help"     goto :_console_log_done
if /i "%~1"=="/?"         goto :_console_log_done
:: THE TEMPORARY FOLDER IS CHECKED BEFORE ANYTHING IS WRITTEN TO IT. Every
:: marker, list and staged script of this audit goes to the temporary folder,
:: and that is the account's own setting: anything running as the account can
:: point it at another computer (the working files and this account's sign-in
:: would go there, and whoever runs that computer could rewrite the markers
:: the verdicts are read from) or at a folder that is not there (no marker
:: could be written). tools\temp_guard.ps1 answers by exit code and opens
:: no folder that is not on a local drive: 50 fine, 55 fine here but the stored
:: setting is not, 51-53 a network or device location and 61-63 a missing
:: folder (use candidate 1, 2 or 3 below), 54 nothing usable (stop). The
:: child of the console-log wrapper inherits both the folder and the answer.
:: The answer is set unconditionally, so a value the caller's environment
:: holds is never read; no answer stays DZ_NOTEMPGUARD and is declared.
:: (Not a DOZE_* name: those are the console-log wrapper's, cleared as
:: leftovers when the child token is absent. This one is set afresh by
:: every run that is not the wrapper's child.)
:: PowerShell uses the temporary folder as it starts (it writes two small
:: test files there, and makes the folder first), so the tool is started
:: with the Windows temporary folder and is handed the two values in
:: question under other names. They are copied with delayed expansion, so
:: a quote or an ampersand in a value is never read as part of a command.
set "DZ_TEMP_STATE=DZ_NOTEMPGUARD"
if not exist "%~dp0tools\temp_guard.ps1" goto :_dz_tg_done
setlocal EnableDelayedExpansion
set "DZ_TG_TEMP=!TEMP!"
set "DZ_TG_TMP=!TMP!"
setlocal DisableDelayedExpansion
set "TEMP=%SystemRoot%\Temp"
set "TMP=%SystemRoot%\Temp"
set "ERRORLEVEL="
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tools\temp_guard.ps1" -C1 "%LOCALAPPDATA%\Temp" -C2 "%USERPROFILE%\AppData\Local\Temp" -C3 "%SystemRoot%\Temp" 2>nul
endlocal & endlocal & set "_DZ_TGRC=%errorlevel%"
if "%_DZ_TGRC%"=="50" set "DZ_TEMP_STATE=ok"
if "%_DZ_TGRC%"=="55" set "DZ_TEMP_STATE=stored"
if "%_DZ_TGRC%"=="51" set "DZ_TEMP_STATE=remote"
if "%_DZ_TGRC%"=="52" set "DZ_TEMP_STATE=remote"
if "%_DZ_TGRC%"=="53" set "DZ_TEMP_STATE=remote"
if "%_DZ_TGRC%"=="61" set "DZ_TEMP_STATE=missing"
if "%_DZ_TGRC%"=="62" set "DZ_TEMP_STATE=missing"
if "%_DZ_TGRC%"=="63" set "DZ_TEMP_STATE=missing"
if "%_DZ_TGRC%"=="51" set "TEMP=%LOCALAPPDATA%\Temp"
if "%_DZ_TGRC%"=="61" set "TEMP=%LOCALAPPDATA%\Temp"
if "%_DZ_TGRC%"=="52" set "TEMP=%USERPROFILE%\AppData\Local\Temp"
if "%_DZ_TGRC%"=="62" set "TEMP=%USERPROFILE%\AppData\Local\Temp"
if "%_DZ_TGRC%"=="53" set "TEMP=%SystemRoot%\Temp"
if "%_DZ_TGRC%"=="63" set "TEMP=%SystemRoot%\Temp"
if "%DZ_TEMP_STATE%"=="remote" set "TMP=%TEMP%"
if "%DZ_TEMP_STATE%"=="missing" set "TMP=%TEMP%"
if "%_DZ_TGRC%"=="54" set "_DZ_TGRC=" & set "DZ_TEMP_STATE=" & echo  [STOP] Nothing was audited. & exit /b 1
set "_DZ_TGRC="
:_dz_tg_done
:: Iterate args explicitly so quoted ("-noConsoleLog") and tab-separated
:: forms still opt out -- substring-matching %* with findstr was fragile.
:: (closes #99)
for %%a in (%*) do if /i "%%~a"=="-noConsoleLog" goto :_console_log_done
:: Skip tee if PS missing -- the existing INIT-2 PS check will produce a
:: clear error downstream instead of a silent broken pipe here. (closes #97)
where powershell >nul 2>&1 || goto :_console_log_done
:: The folder is made WITH its access rules by tools\outdir_guard.ps1, never
:: by a plain mkdir (which lets every account on the PC write to it). A
:: folder that is there and not safe is renamed aside and a new one made;
:: the guard leaves a note of that inside the new folder, and the child puts
:: it in the report. No console log unless the guard answered created, ok or
:: hardened: not elevated, a folder that could not be replaced, or
:: PowerShell refusing the tool are all for the child to say, and nothing
:: is written into a folder nobody has checked.
set "_DZ_WG=DZ_NOGUARD"
:: A real variable named ERRORLEVEL would be read in place of the exit code.
set "ERRORLEVEL="
if not exist "%~dp0tools\outdir_guard.ps1" goto :_dz_wg_read
:: The answer is the exit code (40 created, 41 ok, 42 replaced, 44 refused):
:: a file in the temp folder could be rewritten by another account when
:: the audit runs as SYSTEM. What the tool prints (a refusal) is shown.
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%~dp0tools\outdir_guard.ps1" -Path "C:\SecurityAudit" 2>nul
set "_DZ_WGRC=%errorlevel%"
if "%_DZ_WGRC%"=="40" set "_DZ_WG=ok"
if "%_DZ_WGRC%"=="41" set "_DZ_WG=ok"
if "%_DZ_WGRC%"=="42" set "_DZ_WG=ok"
if "%_DZ_WGRC%"=="44" set "_DZ_WG=" & set "_DZ_WGRC=" & set "DOZE_LOG_DIR=" & echo  [STOP] Nothing was audited. & exit /b 1
set "_DZ_WGRC="
:_dz_wg_read
if not "%_DZ_WG%"=="ok" set "_DZ_WG=" & goto :_console_log_done
set "_DZ_WG="
for /f "usebackq" %%t in (`powershell -NoProfile -NonInteractive -Command "Get-Date -Format yyyyMMdd_HHmmss"`) do set "DOZE_LOG_TS=%%t"
if not defined DOZE_LOG_TS set "DOZE_LOG_TS=unknown"
:: Tee-Object overwrites, so a console log another run already wrote under this
:: name (the "unknown" fallback, or two starts in one second) gets a suffix.
if exist "C:\SecurityAudit\AuditConsole_%DOZE_LOG_TS%.log" set "DOZE_LOG_TS=%DOZE_LOG_TS%_r%RANDOM%%RANDOM%"
set "DOZE_CONSOLE_LOG=C:\SecurityAudit\AuditConsole_%DOZE_LOG_TS%.log"
set "DOZE_EXIT_FILE=%TEMP%\dz_rc_%DOZE_LOG_TS%_%RANDOM%.tmp"
set "DOZE_TEED=1"
echo  [*] Console output also being captured to: %DOZE_CONSOLE_LOG%
:: Merge stderr at CMD level (not PS level) -- PS 5.1 wraps native-exe stderr
:: in NativeCommandError objects when 2>&1 is done inside -Command, which
:: would clutter the log with PS diagnostic noise. CMD-side 2>&1 + CMD pipe
:: into Tee-Object gives a clean stream.
:: The log path is read from the environment, never pasted between single
:: quotes (the noAdmin bat already did): an apostrophe in it would end the
:: string early and lose the whole console capture. -LiteralPath: no wildcards.
call "%~f0" -dzTeeChild %* 2>&1 | powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$input | Tee-Object -LiteralPath $env:DOZE_CONSOLE_LOG"
set "DOZE_EXIT_CODE=0"
if exist "%DOZE_EXIT_FILE%" (
    set /p DOZE_EXIT_CODE=<"%DOZE_EXIT_FILE%"
    del "%DOZE_EXIT_FILE%" >nul 2>&1
)
set "DOZE_TEED="
set "DOZE_LOG_TS="
set "DOZE_CONSOLE_LOG="
set "DOZE_EXIT_FILE="
set "DZ_TEMP_STATE="
set "DZ_PROF_STATE="
exit /b %DOZE_EXIT_CODE%
:_console_log_done
:: -----------------------------------------------------------------------------
:: ====================================================================
::  WIN11 SECURITY FORENSIC AUDIT  v7.3
::  CMD-COMPATIBLE: All PowerShell runs via temp .ps1 file (-File mode).
::  Nation-state TTPs: Microsoft MDDR 2023.
::
::  COMMAND-LINE SWITCHES:
::    -dev       Bypass unsupported OS check (testing/research use)
::    -resume    Resume after interrupted run (skips pre-flight steps)
::    -sdu       Skip threat intel list update from GitHub
::    -nosrp     Skip System Restore Point creation
::    -updateTTP Run CTI skill via Claude Code to pull latest TTPs and
::               auto-generate new detection blocks (requires Claude Code CLI)
::    -importTTP <file>  Merge TTP rows from a pipe-delimited file into
::               ThreatLists/ -- offline alternative to -updateTTP that
::               skips the Claude CLI dependency
::    -vt        Query VirusTotal for SHA256 hashes of priority files
::               (Section 18j). Requires API key in %USERPROFILE%\.vt_token
::    -noVtSelf  Skip the automatic pre-flight binary integrity check
::               (which runs whenever ~/.vt_token exists and network is up)
::    -ctiSkill <file>  Per-run override for the SENTINEL-X CTI skill file
::               used by -updateTTP (threat-intel 1.2.0+: standalone\
::               cyber-threat-intel-prompt.md; pre-1.2.0: the legacy
::               cyber_threat_skill.yaml). Beats DOZESEC_CTI_SKILL env var
::               and auto-discovery.
::    -noConsoleLog  Skip console-output capture (default ON). Without this
::               switch, stdout+stderr are tee'd to
::               C:\SecurityAudit\AuditConsole_<timestamp>.log alongside the
::               report so crashes leave a debuggable trace.
::
::  EXIT CODES:
::    0  Success
::    1  Error (usually fatal - check console output)
::    2  Warning (audit complete but issues found - check report)
::    3  Unsupported OS (use -dev to override)
::    4  Exit pending reboot (Section 1 lists what is queued; Restart, not Shut down)
::    5  Script is running from the TEMP directory (not allowed)
::    7  Pre-flight VT integrity check failed (script-critical binary flagged)
::    8  Audit complete -- CRITICAL findings present (vs 2 = warnings only)
::
::  OUTPUT:  C:\SecurityAudit\SecurityReport_[timestamp].txt
::  SMART:   C:\SecurityAudit\SmartData\
::  LOGS:    C:\SecurityAudit\EventExports\
::  CONSOLE: C:\SecurityAudit\AuditConsole_[timestamp].log  (unless -noConsoleLog)
::  THREATS: C:\SecurityAudit\ThreatLists\
:: ====================================================================
setlocal enabledelayedexpansion

:: ---- Script identity and config ----
set "SCRIPT_VERSION=7.3"
set "SCRIPT_NAME=WIN11_SecurityAudit"
set "SCRIPT_PATH=%~dp0%~nx0"
:: SCRIPT_DIR / SCRIPT_FILE are captured HERE, before the switch-parsing loop,
:: and every later site uses them. cmd.exe's `shift` moves argument zero along
:: with the other arguments, so after the loop argument zero is the LAST SWITCH
:: typed, and the f0 / dp0 / nx0 modifiers resolve that word against the
:: current directory. The RunOnce resume entry was written that way and pointed
:: at "<checkout>\-noVtSelf" -resume on the owner's 2026-09-26 run -- a file
:: that does not exist, so no interrupted run could ever have resumed -- and
:: SCRIPT_DIR was the current directory, so the tools\ folder was found only
:: when run from the checkout. tools\lint_arg0.ps1 fails on any tilde-modified
:: argument zero after the first shift. (No percent signs in this comment on
:: purpose: cmd expands them even in a comment, and an invalid modifier such
:: as a literal tilde-dots-zero aborts the whole script at parse time -- it
:: did, on CI, the first time this note was written.)
set "SCRIPT_DIR=%~dp0"
set "SCRIPT_FILE=%~nx0"
:: The printed Command: lines double any apostrophe in APPDATA with cmd's
:: string substitution, so the pasted PowerShell string stays whole. On an
:: UNDEFINED variable that substitution does not expand to nothing: it leaves
:: stray text that eats the line's own redirection into the report. Windows
:: always sets APPDATA; this makes sure of it. IOCDIR, the other variable
:: printed that way, is set before use. (No percent sign in this comment:
:: cmd expands those even here.)
if not defined APPDATA set "APPDATA=%USERPROFILE%\AppData\Roaming"
:: Set UPDATE_URL to your GitHub raw base URL to enable self-update checks.
:: Leave as-is to skip the update check (placeholder is detected and skipped).
set "UPDATE_URL=https://raw.githubusercontent.com/kj299/doze_sec/main"

:: ---- Console color setup (ANSI escape codes, Win10 1607+) ----
for /f %%a in ('echo prompt $E ^| cmd') do set "ESC=%%a"
set "C_RESET=%ESC%[0m"
set "C_RED=%ESC%[91m"
set "C_GREEN=%ESC%[92m"
set "C_YELLOW=%ESC%[93m"
set "C_BLUE=%ESC%[94m"
set "C_MAGENTA=%ESC%[95m"
set "C_CYAN=%ESC%[96m"
set "C_WHITE=%ESC%[97m"
set "C_BOLD=%ESC%[1m"
set "C_DIM=%ESC%[2m"

:: ---- Runtime state variables ----
set "EXIT_CODE=0"
set "FINDINGS=0"
:: Read by :fatal_preinit_exit, which can be reached before the run lock
:: block sets them: never left to the caller's environment.
set "DZ_LOCKED=0"
set "DZ_LOCK_NOTE="
set "DEV_MODE=0"
set "RESUME_MODE=0"
set "SKIP_THREAT_UPDATE=0"
set "SKIP_SRP=0"
set "UPDATE_TTP=0"
set "RESET_TTP=0"
set "IMPORT_TTP_FILE="
set "CTI_SKILL_SWITCH="
set "VT_CHECK=0"
set "DNS_PROBE=0"
set "READ_SIGNED_OUT=0"
set "DNSPROBE_STATE="
set "PROCPATH_STATE="
set "SUSPTASK_STATE=ungraded"
set "SUSPTASK_N=0"
set "DEFCORE_MODE=unknown"
set "DEFCORE_RT=0"
set "DEFCORE_GRADED=0"
set "DEFCORE_TAMPER=0"
set "DEFCORE_SIGAGE=-1"
set "DEFEXCL_GRADED=0"
set "DEFEXCL_PATHS=0"
set "DEFEXCL_PROCS=0"
set "DEFEXCL_EXTS=0"
set "CODEINT_STATE=ungraded"
set "PPL_STATE=ungraded"
set "LOGCLEAR_STATE=sec=ungraded,sys=ungraded"
set "ACCTEV_STATE=ungraded"
set "WMISUB_STATE=ungraded"
set "PIPES_CS_STATE=ungraded"
set "FW_STATE=ungraded"
set "SMB1_STATE=ungraded"
set "WINRM_STATE=ungraded"
set "CRED_STATE=ungraded"
set "WINLOGON_STATE=ungraded"
set "SBL_STATE=ungraded"
set "UAC_STATE=ungraded"
set "RDP_STATE=ungraded"
set "ACCIFEO_STATE=ungraded"
set "ACCBIN_STATE=ungraded"
set "STICKY_STATE=ungraded"
set "SECBOOT_STATE=ungraded"
set "UNQUOTED_STATE=ungraded"
set "PORTPROXY_STATE=ungraded"
set "SSHD_STATE=ungraded"
set "MPDET_STATE=ungraded"
set "RMM_STATE=ungraded"
set "REBOOT_AGE=unknown"
set "BITLOCKER_STATE=ungraded"
set "EXEC_BLOCKED=0"
:: Set again before the summary; initialised here so a run that ends at INIT
:: (unsupported OS, AUDIT NOT PERFORMED) does not print an empty hygiene line.
set "REPORT_NULS=0"
set "PROCPATH_CLEAN="
set "PROCPATH_BAD=0"
set "PROCPATH_TOTAL=0"
set "PROCPATH_SEEN=0"
set "PROCPATH_NAMES="
set "VT_SELF_SKIP=0"
set "BASELINE_SAVE=0"
set "BASELINE_SKIP=0"
set "NO_CONSOLE_LOG=0"
set "SELFTEST_MODE=0"
set "READONLY_MODE=0"
set "IOC_HITS=0"
set "IOC_GAPS=0"
set "IOC_FROM=0"
set "NETWORK_AVAIL=0"
set "SAFE_MODE=0"
set "RUNONCE_CREATED=0"
set "SKIP_DEFRAG=no"
set "SMART_WARN=0"
set "SMART_GAP=0"
set "FREE_BEFORE=0"
set "FREE_AFTER=0"
set "OS_BUILD=0"
set "OS_VER=unknown"
set "OS_PTYPE=1"
set "WIN_GEN=unknown"
set "IE_VER=unknown"
set "SMARTCTL_PATH="

:: ====================================================================
:: SWITCH PARSING
:: ====================================================================
:parse_args
if "%~1"=="" goto :args_done
if /i "%~1"=="-help"       goto :show_help
if /i "%~1"=="--help"      goto :show_help
if /i "%~1"=="-h"          goto :show_help
if /i "%~1"=="/?"          goto :show_help
if /i "%~1"=="-dev"        set "DEV_MODE=1"
if /i "%~1"=="-resume"     set "RESUME_MODE=1"
if /i "%~1"=="-sdu"        set "SKIP_THREAT_UPDATE=1"
if /i "%~1"=="-nosrp"      set "SKIP_SRP=1"
if /i "%~1"=="-updateTTP"  set "UPDATE_TTP=1"
if /i "%~1"=="-resetTTP"   set "RESET_TTP=1"
if /i "%~1"=="-importTTP"  goto :parse_importttp
if /i "%~1"=="-ctiSkill"   goto :parse_ctiskill
if /i "%~1"=="-vt"         set "VT_CHECK=1"
if /i "%~1"=="-dnsprobe"   set "DNS_PROBE=1"
if /i "%~1"=="-readSignedOut" set "READ_SIGNED_OUT=1"
if /i "%~1"=="-noVtSelf"   set "VT_SELF_SKIP=1"
if /i "%~1"=="-baseline"   set "BASELINE_SAVE=1"
if /i "%~1"=="-noBaseline" set "BASELINE_SKIP=1"
if /i "%~1"=="-noConsoleLog" set "NO_CONSOLE_LOG=1"
if /i "%~1"=="-selftest"   set "SELFTEST_MODE=1"
if /i "%~1"=="-readonly"   set "READONLY_MODE=1"
shift
goto :parse_args
:parse_importttp
shift
if "%~1"=="" (
    echo  [ERROR] -importTTP requires a file path argument.
    echo  Example: %SCRIPT_FILE% -importTTP C:\path\to\ttp_feed.txt
    exit /b 1
)
set "IMPORT_TTP_FILE=%~1"
set "UPDATE_TTP=1"
shift
goto :parse_args
:parse_ctiskill
shift
if "%~1"=="" (
    echo  [ERROR] -ctiSkill requires a file path argument.
    echo  Example: %SCRIPT_FILE% -updateTTP -ctiSkill C:\path\to\threat-intel\standalone\cyber-threat-intel-prompt.md
    exit /b 1
)
set "CTI_SKILL_SWITCH=%~1"
shift
goto :parse_args
:args_done
:: OUTDIR is decided HERE, once, unconditionally, before anything reads it.
:: It used to be set only for -selftest at this point, and the -resetTTP and
:: -updateTTP handlers below fell back to it with an "if not defined" test,
:: so an OUTDIR inherited from the environment (a common name in build tools)
:: reached them: -resetTTP deleted the ioc_*.txt lists in THAT folder, and
:: -updateTTP wrote its merge where the audit never reads it, outside the
:: folder the run lock guards.
:: -selftest: quarantine everything a test-harness run writes under a subdir,
:: so a report full of PLANTED findings can never be mistaken for, or
:: auto-diffed against, a real audit.
set "OUTDIR=C:\SecurityAudit"
if "%SELFTEST_MODE%"=="1" set "OUTDIR=C:\SecurityAudit\selftest"
:: -readonly: change nothing on this machine outside OUTDIR and the temp
:: folder, and make no network connections. Forces the skips that keep the
:: run inspect-only and refuses the switches that require the network.
:: tools\lint_readonly.ps1 enforces that every mutation/egress site in this
:: script stays behind one of these gates.
if "%READONLY_MODE%"=="1" set "SKIP_SRP=1"
if "%READONLY_MODE%"=="1" set "SKIP_THREAT_UPDATE=1"
if "%READONLY_MODE%"=="1" set "VT_SELF_SKIP=1"
if "%READONLY_MODE%"=="1" if "%VT_CHECK%"=="1" goto :readonly_conflict
if "%READONLY_MODE%"=="1" if "%DNS_PROBE%"=="1" goto :readonly_conflict
if "%READONLY_MODE%"=="1" if "%READ_SIGNED_OUT%"=="1" goto :readonly_conflict_rso
if "%READONLY_MODE%"=="1" if "%UPDATE_TTP%"=="1" goto :readonly_conflict
goto :help_done

:readonly_conflict_rso
echo.
echo  [ERROR] -readonly cannot be combined with -readSignedOut: reading a signed-out
echo          account mounts a copy of its registry, a change outside the output folder.
echo  Exit code: 1 -- audit did not run
endlocal & exit /b 1

:readonly_conflict
echo.
echo  [ERROR] -readonly cannot be combined with -vt, -dnsprobe, -updateTTP or -importTTP:
echo          those switches make network connections. Drop one side and re-run.
echo  Exit code: 1 -- audit did not run
endlocal & exit /b 1

:show_help
echo.
echo.
echo  %C_BOLD%%C_WHITE%====================================================================
echo   WIN11 SECURITY FORENSIC AUDIT  v%SCRIPT_VERSION%
echo   SENTINEL-X CTI Integration
echo  ====================================================================%C_RESET%
echo.
echo  %C_BOLD%USAGE:%C_RESET%  %C_CYAN%%SCRIPT_FILE%%C_RESET% [switches]
echo.
echo  %C_BOLD%SWITCHES:%C_RESET%
echo.
echo    %C_GREEN%-dev%C_RESET%         Bypass the unsupported-OS check. Use on Server editions,
echo                 Windows 8.1, or unrecognised builds for testing/research.
echo.
echo    %C_GREEN%-resume%C_RESET%      Skip pre-flight steps 8-14 (RunOnce key, network, self-update,
echo                 F8 boot menu, SRP, disk config, SMART). Used automatically
echo                 by the RunOnce key if a previous run was interrupted by a
echo                 reboot or crash.
echo.
echo    %C_GREEN%-sdu%C_RESET%         Skip threat intel list update from the configured GitHub
echo                 URL. Useful on air-gapped systems or slow connections.
echo.
echo    %C_GREEN%-nosrp%C_RESET%       Skip System Restore Point creation. Saves 30-60 seconds
echo                 if you already have a recent restore point.
echo.
echo    %C_GREEN%-baseline%C_RESET%    Capture/refresh a BASELINE snapshot of security-relevant
echo                 state ^(drivers, services, tasks, autoruns, listening ports,
echo                 local admins, root CAs^). Once a baseline exists, every later
echo                 run automatically reports what is NEW, CHANGED or REMOVED --
echo                 the strongest signal against a targeted implant that matches
echo                 no known signature. Capture it as early as possible: a
echo                 baseline taken on an already-compromised PC records the
echo                 implant as normal.
echo    %C_GREEN%-noBaseline%C_RESET%  Skip baseline capture and differential analysis.
echo    %C_GREEN%-updateTTP%C_RESET%   Refresh the ThreatLists/ IOC files before the audit.
echo                 Requires network. Downloads latest indicators from the
echo                 configured threat intelligence source.
echo.
echo    %C_GREEN%-resetTTP%C_RESET%    Restore the runtime ThreatLists ^(C:\SecurityAudit^)
echo                 to the pristine shipped baseline before the audit.
echo                 Clears runtime ioc_*.txt / ttp_manifest.txt so a prior
echo                 -updateTTP pull cannot leave stale indicators behind.
echo                 Combine with -updateTTP for a clean slate then fresh pull.
echo.
echo    %C_GREEN%-importTTP%C_RESET% ^<file^>
echo                 Merge TTP rows from a pipe-delimited file into the
echo                 ThreatLists/ IOC files. Same sanitization and merge
echo                 pipeline as -updateTTP but skips the Claude Code CLI
echo                 dependency -- useful when AI LLMs are unavailable or
echo                 you maintain your own CTI feed (MISP export, OTX
echo                 pulse, internal SOC enrichment, etc.).
echo                 File format (one row per line, no header):
echo                   MITRE_ID^|Name^|Detection_Method^|Detection_Value^|Severity^|Actor
echo                 Detection_Method must be one of: registry key, event id,
echo                 process name, file path, named pipe, wmi query.
echo                 Detection_Value is sanitized -- shell metacharacters
echo                 (quotes, ;, ^|, ^&, ^<, ^>, parens, braces, ^^) cause the
echo                 row to be dropped.
echo.
echo    %C_GREEN%-ctiSkill%C_RESET% ^<file^>
echo                 Per-run override for the SENTINEL-X CTI skill file location
echo                 used by -updateTTP. Highest precedence: wins over the
echo                 DOZESEC_CTI_SKILL env var and auto-discovery. Use this
echo                 when your threat-intel\ clone lives somewhere the script
echo                 doesn't auto-find ^(default search: ..\threat-intel\,
echo                 ..\prompts\threat-intel\, ..\skills\threat-intel\,
echo                 .\threat-intel\^). If neither switch, env var, nor
echo                 auto-discovery resolves the file, the script prompts
echo                 interactively.
echo.
echo    %C_GREEN%-vt%C_RESET%          Query VirusTotal for SHA256 hashes of priority files
echo                 (recent EXE/DLL/PS/VBS in TEMP/Downloads/AppData and
echo                 recent drivers in System32\drivers). Requires a VT API
echo                 key in %%USERPROFILE%%\.vt_token (single line, no quotes).
echo                 Capped at 20 files; free-tier rate limit ~16 s/file
echo                 (~5 min for the full set). Only hashes are sent; file
echo                 contents are never uploaded.
echo.
echo    %C_GREEN%-dnsprobe%C_RESET%    Active DNS integrity probe (Section 3). Resolves a
echo                 fixed list of LEGITIMATE Windows/Defender/connectivity
echo                 domains and flags any that fail to resolve or resolve to
echo                 a non-public IP -- the signature of malware blackholing
echo                 update/AV traffic via DNS/HOSTS hijack (T1562.001).
echo                 SAFE: never resolves attacker/C2 IOC domains, so it sends
echo                 no queries to malicious infrastructure. Off by default.
echo.
echo    %C_GREEN%-noVtSelf%C_RESET%    Skip the automatic pre-flight VT integrity check on
echo                 the script-critical binaries (PWSH, wmic, wevtutil, reg).
echo                 By default that check runs whenever %%USERPROFILE%%\.vt_token
echo                 exists and the network is up. Adds ~50 s to startup but
echo                 detects tampered system binaries before any audit data
echo                 is collected. Audit aborts with EXIT_CODE=7 if any
echo                 binary is flagged malicious by VT.
echo.
echo    %C_GREEN%-readSignedOut%C_RESET%  Section 5: also read the Run keys of accounts that are NOT
echo                 signed in (elevated only; refused with -readonly). Each is
echo                 copied from a Volume Shadow Copy and the copy mounted. WARNING:
echo                 if shadow-copy storage is full, Windows deletes your OLDEST
echo                 restore point to make room, and on a work PC your security
echo                 software or IT may raise an intrusion alert (esentutl /vss is
echo                 also how attackers copy locked files). Off by default.
echo.
echo    %C_GREEN%-noConsoleLog%C_RESET%  Skip console-output capture (default ON). By default
echo    %C_GREEN%-readonly%C_RESET%      Inspect only: change nothing on this machine outside the output
echo                 folder and the temp folder, and make no network connections.
echo                 Skips the RunOnce key, F8 boot menu, restore point and update
echo                 checks; refuses -vt, -dnsprobe, -updateTTP and -importTTP.
echo                 Used by tests\field_test.ps1 for false-positive hunting on
echo                 a real machine.
echo    %C_GREEN%-selftest%C_RESET%      Test-harness mode: write everything under C:\SecurityAudit\selftest\
echo                 the script self-tees stdout+stderr to
echo                 C:\SecurityAudit\AuditConsole_^<timestamp^>.log so crashes
echo                 leave a debuggable trace alongside the report. Pass this
echo                 to opt out -- e.g. when driving the script from CI where
echo                 the parent already captures output.
echo.
echo    %C_GREEN%-help, -h, /?, --help%C_RESET%
echo                 Show this help screen and exit.
echo.
echo  %C_BOLD%EXAMPLES:%C_RESET%
echo.
echo    Run as Administrator (full audit):
echo      Right-click ^> Run as administrator
echo      %SCRIPT_FILE%
echo.
echo    Run on unsupported OS for research:
echo      %SCRIPT_FILE% -dev
echo.
echo    Combine switches:
echo      %SCRIPT_FILE% -nosrp -sdu
echo.
echo  %C_BOLD%AUDIT SECTIONS (18 total):%C_RESET%
echo.
echo    Pre-flight (INIT 1-14):
echo      Temp path check, admin detection, OS version, Safe Mode,
echo      log dirs, resume detection, RunOnce key, network check,
echo      self-update, F8 boot menu, SRP, disk config, SMART
echo.
echo    Security Audit:
echo      1.  System identity and patch level
echo      2.  User accounts and privilege audit
echo      3.  Network configuration and live connections
echo      4.  Running processes (LOLBins, RMM tools, suspicious paths)
echo      5.  Startup and persistence mechanisms
echo      6.  Scheduled tasks
echo      7.  Windows services audit
echo      8.  Firewall configuration
echo      9.  Windows Defender and AV status
echo      10. SMB, RDP and remote access
echo      11. PowerShell security
echo      12. Credential and LSASS protection
echo      13. System hardening
echo      14. Suspicious files and file system anomalies
echo      15. Installed software and driver audit
echo      16. Windows Event Log anomalies
echo      17. Nation-state threat indicators
echo      18. CTI-driven IOC sweep (SENTINEL-X threat intelligence)
echo.
echo  %C_BOLD%SECTION 18 -- CTI IOC SWEEP:%C_RESET%
echo    Reads IOC files from ThreatLists/ and matches against the live
echo    system. Sub-checks:
echo      18a  Process name IOC match
echo      18b  Named pipe IOC match (C2 frameworks)
echo      18c  Service IOC match
echo      18d  Malware staging file path check
echo      18e  Scheduled task IOC match
echo      18f  DNS cache C2 domain match
echo      18g  LOLBin command-line pattern match
echo      18h  Suspicious registry key check
echo      18i  MITRE ATT^&CK TTP coverage summary
echo.
echo  %C_BOLD%IOC FILES (ThreatLists/ directory):%C_RESET%
echo    ioc_processes.txt       Malicious process names
echo    ioc_named_pipes.txt     C2 named pipes
echo    ioc_services.txt        Malicious service names
echo    ioc_registry.txt        Suspicious registry keys
echo    ioc_file_paths.txt      Known malware staging paths
echo    ioc_scheduled_tasks.txt Malicious task names
echo    ioc_domains.txt         C2 domains
echo    ioc_hashes.txt          SHA256 malware hashes
echo    ioc_lolbins.txt         LOLBin command patterns
echo    ttp_manifest.txt        MITRE ATT^&CK technique map
echo.
echo  %C_BOLD%EXIT CODES:%C_RESET%
echo    0  Success -- all checks passed
echo    1  Fatal error (check console output)
echo    2  Warning -- audit complete but issues found
echo    3  Unsupported OS (use -dev to override)
echo    4  Reboot pending (Section 1 lists what is queued and whether it predates the last boot)
echo    5  Script ran from TEMP directory (move and re-run)
echo    7  Pre-flight VT integrity check failed (script-critical binary)
echo    8  Audit complete -- CRITICAL findings present (2 = warnings only)
echo.
echo  %C_BOLD%OUTPUT:%C_RESET%
echo    C:\SecurityAudit\SecurityReport_[timestamp].txt
echo    SMART data:    C:\SecurityAudit\SmartData\
echo    Event exports: C:\SecurityAudit\EventExports\
echo    IOC copies:    C:\SecurityAudit\ThreatLists\
echo.
echo  %C_BOLD%THREAT COVERAGE:%C_RESET%
echo    APT/Nation-State: Volt Typhoon, Salt Typhoon, Midnight Blizzard,
echo      Forest Blizzard, Scattered Spider, Lazarus Group, Flax Typhoon,
echo      Linen Typhoon, Violet Typhoon, Peach/Mango Sandstorm, APT29
echo    Ransomware: LockBit 3.0, BlackCat/ALPHV, Akira, Play, Royal,
echo      Black Basta, Rhysida, Medusa
echo    Credential: BYOVD, Mimikatz variants, Kerberoasting, NTLM relay
echo    C2 Frameworks: Cobalt Strike, Sliver, Brute Ratel, Havoc, Mythic
echo    Supply Chain: Trojanized packages, compromised update mechanisms
echo.
echo  ====================================================================
echo.
endlocal & exit /b 0
:help_done

:: ---- Only administrators may write to the output folder ------------------
:: (tools\outdir_guard.ps1) A folder made under C:\ with a plain mkdir lets
:: every account on the PC change the files in it -- measured on a runner,
:: 2026-12-25 -- and this audit reads its lists from that folder and calls a
:: batch file in it, elevated. The guard makes the folder already locked, or
:: renames aside one that is not safe and makes a new one, BEFORE anything
:: below reads or writes it. Its answer is its exit code, never a file and
:: never defaulted to ok:
::   created / ok / hardened   go on (hardened: a folder was renamed aside;
::                             the note is in the new folder, see the report)
::   not-elevated              stop here: nothing below may write the folder
::   refused                   stop: the folder could not be replaced
::   (no answer)               PowerShell did not run it. Nothing is written
::                             to C:\SecurityAudit: the output goes to a
::                             folder in this account's own temp folder, the
::                             script-policy probe further down says why and
::                             stops the run; if THAT passes, the run stops
::                             there for this.
set "DZ_GUARD_STATE=DZ_NOGUARD"
set "DZ_GUARD_MOVED="
set "DZ_GUARD_BLIND=0"
:: A real variable named ERRORLEVEL would be read in place of the exit code.
set "ERRORLEVEL="
if not exist "%SCRIPT_DIR%tools\outdir_guard.ps1" goto :outdir_guard_noanswer
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\outdir_guard.ps1" -Path "C:\SecurityAudit" 2>nul
set "DZ_GUARD_RC=%errorlevel%"
if "%DZ_GUARD_RC%"=="40" set "DZ_GUARD_STATE=created"
if "%DZ_GUARD_RC%"=="41" set "DZ_GUARD_STATE=ok"
if "%DZ_GUARD_RC%"=="42" set "DZ_GUARD_STATE=hardened"
if "%DZ_GUARD_RC%"=="43" set "DZ_GUARD_STATE=not-elevated"
if "%DZ_GUARD_RC%"=="44" set "DZ_GUARD_STATE=refused"
if "%DZ_GUARD_STATE%"=="created" goto :outdir_guard_done
if "%DZ_GUARD_STATE%"=="ok" goto :outdir_guard_done
if "%DZ_GUARD_STATE%"=="hardened" goto :outdir_guard_done
if "%DZ_GUARD_STATE%"=="not-elevated" goto :outdir_guard_notadmin
if "%DZ_GUARD_STATE%"=="DZ_NOGUARD" goto :outdir_guard_noanswer
:: refused: the tool has printed why and what to do.
echo  [STOP] Nothing was audited.
set "EXIT_CODE=1"
goto :fatal_preinit_exit
:outdir_guard_notadmin
echo.
echo  [FATAL] Must be run as Administrator.
echo  Right-click the script and choose "Run as administrator".
echo.
set "EXIT_CODE=1"
goto :fatal_preinit_exit
:outdir_guard_noanswer
:: -resetTTP and -updateTTP write into the folder before the script-policy
:: probe runs, so they do not go on without an answer.
if "%RESET_TTP%%UPDATE_TTP%"=="00" goto :outdir_guard_fallback
echo.
echo  [STOP] tools\outdir_guard.ps1 did not run, so C:\SecurityAudit was not checked: -resetTTP and -updateTTP write there.
echo  [STOP] Run the audit once with no switch: it says why PowerShell will not run this audit's helper scripts.
set "EXIT_CODE=1"
goto :fatal_preinit_exit
:outdir_guard_fallback
:: Nobody checked C:\SecurityAudit, so this run does not touch it.
set "OUTDIR=%TEMP%\SecurityAudit_notrun"
echo  [*] tools\outdir_guard.ps1 gave no answer: this run writes to %TEMP%\SecurityAudit_notrun, not C:\SecurityAudit.
:outdir_guard_done
:: The output-folder lock lives in the folder this run will write (its
:: -selftest quarantine when -selftest): OUTDIR, decided after the argument
:: parse, because the -resetTTP/-updateTTP handlers below already write
:: into it.
set "DZ_LOCKDIR=%OUTDIR%"
if not exist "%DZ_LOCKDIR%" mkdir "%DZ_LOCKDIR%"
:: ---- One audit at a time (run lock, tools\run_lock.ps1) -------------------
:: Two audits at once corrupt each other: both bats write the same fixed
:: %TEMP%\dz_* names and the same output folder (the threat lists Section 18
:: reads, SmartData, the baseline). The RunOnce resume entry written at INIT 8
:: fired six seconds into a live CI run and started a second audit beside the
:: first. So a lock is taken in BOTH places -- the temp folder and the output
:: folder -- before either is written; busy if either is held by a live
:: audit. It names the live cmd running this audit by PID, creation time and
:: image; a lock whose holder is gone (a reboot or crash mid-run) is replaced,
:: so a real resume proceeds. Each lock carries this run's token, and only a
:: lock still carrying it is released. A missing or refused helper, or one
:: that cannot tell, runs the audit unlocked and says so.
set "DZ_LOCK=%TEMP%\dz_audit_running.lock"
set "DZ_LOCK2=%DZ_LOCKDIR%\dz_audit_running.lock"
set "DZ_LOCKED=0"
set "DZ_LOCK_STATE=unknown"
:: %RANDOM% is seeded per second, so two runs started in the same second
:: would share it: the centiseconds of the clock separate them.
set "DZ_LOCK_ID=%RANDOM%%TIME:~-2%%RANDOM%%RANDOM%"
set "DZ_LOCK_STATEFILE=%TEMP%\dz_lock_state_%DZ_LOCK_ID%.txt"
set "DZ_LOCK_NOTE=%TEMP%\dz_lock_note_%DZ_LOCK_ID%.txt"
if exist "%SCRIPT_DIR%tools\run_lock.ps1" powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\run_lock.ps1" -LockFiles "%DZ_LOCK%|%DZ_LOCK2%" -StateFile "%DZ_LOCK_STATEFILE%" -NoteFile "%DZ_LOCK_NOTE%" -Label "%SCRIPT_NAME%" -Token "%DZ_LOCK_ID%" >nul 2>&1
if exist "%DZ_LOCK_STATEFILE%" set /p DZ_LOCK_STATE=<"%DZ_LOCK_STATEFILE%"
del "%DZ_LOCK_STATEFILE%" 2>nul
if "%DZ_LOCK_STATE%"=="acquired" set "DZ_LOCKED=1"
if "%DZ_LOCK_STATE%"=="replaced-stale" set "DZ_LOCKED=1"
if exist "%DZ_LOCK_NOTE%" goto :run_lock_noted
>"%DZ_LOCK_NOTE%" echo  [INFO] Run lock NOT taken: tools\run_lock.ps1 did not run, so this audit runs without protection against a second audit started beside it.
:run_lock_noted
if not "%DZ_LOCK_STATE%"=="busy" goto :run_lock_done
echo.
type "%DZ_LOCK_NOTE%"
del "%DZ_LOCK_NOTE%" 2>nul
set "EXIT_CODE=1"
goto :fatal_preinit_exit
:run_lock_done

:: ====================================================================
:: -resetTTP HANDLER
::   Deletes the runtime ThreatList copies in %OUTDIR%\ThreatLists so the
::   seeding below re-copies the pristine shipped baseline. Use after a bad
::   -updateTTP pull left non-discriminating indicators in the runtime lists.
::   Runs BEFORE the -updateTTP handler so "-resetTTP -updateTTP" means
::   clean slate, then fresh pull.
:: ====================================================================
if "%RESET_TTP%"=="0" goto :skip_reset_ttp
echo.
echo ====================================================================
echo  -resetTTP: Restoring runtime ThreatLists to the shipped baseline
echo ====================================================================
if exist "%OUTDIR%\ThreatLists" (
    del /q "%OUTDIR%\ThreatLists\ioc_*.txt" 2>nul
    del /q "%OUTDIR%\ThreatLists\ttp_manifest.txt" 2>nul
    del /q "%OUTDIR%\ThreatLists\ttp_generated_checks.bat" 2>nul
    del /q "%OUTDIR%\ThreatLists\ttp_update_*.txt" 2>nul
    rem del leaves errorlevel 0 even when a file is locked or denied, so the
    rem result is checked by looking, never assumed.
    set "_RTTP_LEFT="
    if exist "%OUTDIR%\ThreatLists\ioc_*.txt" set "_RTTP_LEFT=1"
    if exist "%OUTDIR%\ThreatLists\ttp_manifest.txt" set "_RTTP_LEFT=1"
    if exist "%OUTDIR%\ThreatLists\ttp_generated_checks.bat" set "_RTTP_LEFT=1"
    if defined _RTTP_LEFT echo  [WARN] Some runtime IOC lists could not be deleted -- they are still in the runtime ThreatLists folder; close any program holding them and run -resetTTP again.
    if not defined _RTTP_LEFT echo  [OK] Runtime IOC lists cleared -- the shipped baseline will be re-seeded.
    set "_RTTP_LEFT="
) else (
    echo  [OK] No runtime ThreatLists directory yet -- nothing to reset.
)
echo.
:skip_reset_ttp

:: ====================================================================
:: -updateTTP / -importTTP HANDLER
::   -updateTTP : invoke SENTINEL-X CTI skill via Claude Code CLI to
::                generate fresh TTP rows
::   -importTTP <file> : skip the LLM call and use the supplied
::                pipe-delimited file as the TTP source
:: Both feed into the same sanitization + IOC merge pipeline below.
:: ====================================================================
if "%UPDATE_TTP%"=="0" goto :skip_ttp_update

echo.
echo ====================================================================
if defined IMPORT_TTP_FILE (
    echo  -importTTP: Loading TTP rows from %IMPORT_TTP_FILE%
) else (
    echo  -updateTTP: Invoking CTI Skill via Claude Code
)
echo ====================================================================
echo.

:: OUTDIR was decided after the argument parse. The two names this handler
:: decides with an "if not defined" fallback are cleared first, so neither is
:: taken from the caller's environment: IOC_GUID names a temp file that is
:: written and deleted, TTP_TODAY names the update file that is written,
:: rewritten and deleted.
set "IOC_GUID="
set "TTP_TODAY="
if not exist "%OUTDIR%\ThreatLists" mkdir "%OUTDIR%\ThreatLists" 2>nul
:: Seed the runtime ThreatLists from the shipped baseline BEFORE merging, so
:: -updateTTP appends new IOCs to the runtime copy (never the git checkout).
:: Per-file copy-if-missing -- mirrors the main seeding at INIT time and is
:: idempotent, so hand-edited runtime files are preserved.
:: Reconcile the runtime lists with the release baseline (tools\threat_list_seed.ps1):
:: a copy older than or forked from the shipped file is replaced and reported;
:: an -updateTTP refresh newer than the release is kept. Copy-if-missing alone
:: left a per-user copy of ioc_registry.txt behind the |BadValue column, and it
:: reported UAC ON and LSASS PPL ON as registry IOCs (2026-09-24).
if exist "%SCRIPT_DIR%tools\threat_list_seed.ps1" (
    rem -SkipGeneratedChecks: this early call reports nothing, so the CTI checks file is left
    rem for the INIT call, whose output reaches the report.
    powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\threat_list_seed.ps1" -ShippedDir "%SCRIPT_DIR%ThreatLists" -RuntimeDir "%OUTDIR%\ThreatLists" -SkipGeneratedChecks >nul 2>&1
) else (
    for %%f in (ioc_processes.txt ioc_named_pipes.txt ioc_services.txt ioc_registry.txt ioc_file_paths.txt ioc_scheduled_tasks.txt ioc_domains.txt ioc_hashes.txt ioc_lolbins.txt ttp_manifest.txt) do (
        if not exist "%OUTDIR%\ThreatLists\%%f" if exist "%SCRIPT_DIR%ThreatLists\%%f" copy /y "%SCRIPT_DIR%ThreatLists\%%f" "%OUTDIR%\ThreatLists\" >nul 2>&1
        if exist "%OUTDIR%\ThreatLists\%%f" attrib -r "%OUTDIR%\ThreatLists\%%f" >nul 2>&1
    )
)
:: Compute today's date as locale-independent yyyyMMdd via PowerShell.
:: %date% is locale-dependent (US=ddd MM/DD/YYYY, ISO=YYYY-MM-DD, DE=DD.MM.YYYY,
:: etc.) and substring slicing produces garbage on non-US systems.
for /f "usebackq" %%i in (`powershell -NoProfile -NonInteractive -Command "Get-Date -Format yyyyMMdd"`) do set "TTP_TODAY=%%i"
if not defined TTP_TODAY set "TTP_TODAY=unknown"
set "TTP_OUTPUT=%OUTDIR%\ThreatLists\ttp_update_%TTP_TODAY%.txt"
set "TTP_BLOCKS=%OUTDIR%\ThreatLists\ttp_generated_checks.bat"

if defined IMPORT_TTP_FILE (
    if not exist "%IMPORT_TTP_FILE%" (
        echo  [ERROR] -importTTP file not found: %IMPORT_TTP_FILE%
        echo  Skipping TTP merge.
        goto :skip_ttp_update
    )
    copy /y "%IMPORT_TTP_FILE%" "%TTP_OUTPUT%" >nul 2>&1
    if errorlevel 1 (
        echo  [ERROR] Failed to copy %IMPORT_TTP_FILE% to %TTP_OUTPUT%.
        goto :skip_ttp_update
    )
    echo  [OK] Loaded TTP rows from %IMPORT_TTP_FILE%. Skipping CTI skill call.
    echo  [INFO] Output staged at: %TTP_OUTPUT%
    goto :sanitize_ttp_output
)

echo  This will call the SENTINEL-X Cyber Threat Intelligence skill
echo  to pull the latest TTPs and generate new detection blocks.
echo.

:: Check Claude Code CLI is available
where claude >nul 2>&1
if %errorlevel% neq 0 (
    echo  [ERROR] Claude Code CLI not found in PATH.
    echo  Install: https://docs.anthropic.com/en/docs/claude-code
    echo  Or run: npm install -g @anthropic-ai/claude-code
    echo.
    echo  Tip: pre-stage TTP rows in a pipe-delimited file and use
    echo       %SCRIPT_FILE% -importTTP ^<file^>  to skip the Claude CLI dependency.
    echo.
    echo  Falling back to existing TTP checks.
    goto :skip_ttp_update
)

:: CTI skill file resolution. Resolution order (highest to lowest):
::   1. -ctiSkill <path> switch (this run only; doesn't persist)
::   2. DOZESEC_CTI_SKILL env var (persists across runs via setx)
::   3. Auto-discovery across common layouts
::   4. Interactive prompt as last-resort fallback
:: threat-intel 1.2.0 renamed/split the old cyber_threat_skill.yaml; the
:: self-contained standalone\cyber-threat-intel-prompt.md is now the
:: preferred file (it carries the full SKILL workflow plus the 1.5.0
:: starter-first SIEM rules). Legacy yaml paths are kept as fallbacks for
:: pre-1.2.0 clones. Do NOT point this at spec.yaml alone -- it omits the
:: workflow and the SIEM starter rules.
:: The discovered/supplied path is written back into DOZESEC_CTI_SKILL so
:: anything downstream sees one canonical value. CTI_SKILL_SOURCE tracks
:: where the path came from so the "found but missing" WARN can name the
:: right knob to tweak.
set "CTI_SKILL_PATH="
set "CTI_SKILL_SOURCE="

if defined CTI_SKILL_SWITCH (
    set "CTI_SKILL_PATH=%CTI_SKILL_SWITCH%"
    set "CTI_SKILL_SOURCE=-ctiSkill switch"
)
if not defined CTI_SKILL_PATH if defined DOZESEC_CTI_SKILL (
    set "CTI_SKILL_PATH=%DOZESEC_CTI_SKILL%"
    set "CTI_SKILL_SOURCE=DOZESEC_CTI_SKILL env var"
)
if not defined CTI_SKILL_PATH (
    for %%P in (
        "%SCRIPT_DIR%..\threat-intel\standalone\cyber-threat-intel-prompt.md"
        "%SCRIPT_DIR%..\prompts\threat-intel\standalone\cyber-threat-intel-prompt.md"
        "%SCRIPT_DIR%..\skills\threat-intel\standalone\cyber-threat-intel-prompt.md"
        "%SCRIPT_DIR%threat-intel\standalone\cyber-threat-intel-prompt.md"
        "%SCRIPT_DIR%..\threat-intel\cyber_threat_skill.yaml"
        "%SCRIPT_DIR%..\prompts\threat-intel\cyber_threat_skill.yaml"
        "%SCRIPT_DIR%..\skills\threat-intel\cyber_threat_skill.yaml"
        "%SCRIPT_DIR%threat-intel\cyber_threat_skill.yaml"
    ) do (
        if not defined CTI_SKILL_PATH if exist "%%~fP" (
            set "CTI_SKILL_PATH=%%~fP"
            set "DOZESEC_CTI_SKILL=%%~fP"
            set "CTI_SKILL_SOURCE=auto-discovery"
        )
    )
)

:: Last resort: ask the user. Candidate paths are shown relative to the
:: script dir so the visual list is short and scannable; the absolute root
:: is printed once underneath in case the user needs the full path.
if not defined CTI_SKILL_PATH (
    echo  [WARN] No CTI skill file was found in any expected location:
    echo           - ..\threat-intel\standalone\cyber-threat-intel-prompt.md   ^(threat-intel 1.2.0+^)
    echo           - ..\prompts\threat-intel\standalone\cyber-threat-intel-prompt.md
    echo           - ..\skills\threat-intel\standalone\cyber-threat-intel-prompt.md
    echo           - .\threat-intel\standalone\cyber-threat-intel-prompt.md
    echo           - the same four roots with the legacy cyber_threat_skill.yaml ^(pre-1.2.0^)
    echo           ^(relative to: %SCRIPT_DIR%^)
    echo.
    echo  Tip: use the self-contained standalone\cyber-threat-intel-prompt.md.
    echo       Do NOT point at spec.yaml alone -- it omits the SKILL workflow
    echo       and the 1.5.0 starter-first SIEM rules.
    echo.
    echo  Set a path now ^(or press ENTER to skip the TTP update^):
    set "USER_CTI_PATH="
    set /p "USER_CTI_PATH=  Path to CTI skill/prompt file: "
    if not defined USER_CTI_PATH (
        echo  [INFO] No path provided. Skipping TTP update.
        goto :skip_ttp_update
    )
    set "CTI_SKILL_PATH=!USER_CTI_PATH!"
    set "DOZESEC_CTI_SKILL=!USER_CTI_PATH!"
    set "CTI_SKILL_SOURCE=interactive prompt"
)

if not exist "%CTI_SKILL_PATH%" (
    echo  [WARN] CTI skill file not found at: %CTI_SKILL_PATH%
    echo         ^(source: %CTI_SKILL_SOURCE%^)
    echo  Cannot generate TTP update. Skipping.
    goto :skip_ttp_update
)
rem Reject a directory: a trailing-backslash test is true only for a folder.
rem Without this, "type <dir>" below fails and the TTP update silently breaks.
if exist "%CTI_SKILL_PATH%\" (
    echo  [WARN] CTI skill path is a directory, not a file: %CTI_SKILL_PATH%
    echo         ^(source: %CTI_SKILL_SOURCE%^)
    echo         Point it at the prompt FILE, e.g.
    echo         ...\threat-intel\standalone\cyber-threat-intel-prompt.md
    echo  Cannot generate TTP update. Skipping.
    goto :skip_ttp_update
)

echo  [OK] CTI skill: %CTI_SKILL_PATH%  ^(source: %CTI_SKILL_SOURCE%^)

:: Persistence hint only after a successful interactive prompt -- no point
:: suggesting setx for a switch/env/auto-discovery path the user already
:: configured deliberately.
if /i "%CTI_SKILL_SOURCE%"=="interactive prompt" (
    echo  Tip: persist this for future runs:  setx DOZESEC_CTI_SKILL "%CTI_SKILL_PATH%"
    echo       or per-run:                    %SCRIPT_FILE% -updateTTP -ctiSkill "%CTI_SKILL_PATH%"
)

:: Collect existing IOC entries for deduplication
:: Use a GUID for the temp filename so a same-user local attacker cannot pre-create/race the path
for /f "usebackq delims=" %%g in (`powershell -NoProfile -NonInteractive -Command "[guid]::NewGuid().ToString('N')"`) do set "IOC_GUID=%%g"
if not defined IOC_GUID set "IOC_GUID=%RANDOM%%RANDOM%%RANDOM%"
set "EXISTING_IOCS=%TEMP%\existing_iocs_%IOC_GUID%.txt"
if exist "%SCRIPT_DIR%ThreatLists" (
    type "%SCRIPT_DIR%ThreatLists\ioc_processes.txt" 2>nul | findstr /v /r "^#" > "%EXISTING_IOCS%" 2>nul
    type "%SCRIPT_DIR%ThreatLists\ioc_named_pipes.txt" 2>nul | findstr /v /r "^#" >> "%EXISTING_IOCS%" 2>nul
    type "%SCRIPT_DIR%ThreatLists\ttp_manifest.txt" 2>nul | findstr /v /r "^#" >> "%EXISTING_IOCS%" 2>nul
)

echo  [*] Querying CTI skill for latest Windows endpoint TTPs...
echo  [*] Output: %TTP_OUTPUT%
echo  [*] Mode: INCREMENTAL (merging with existing IOCs)
echo.

:: Build stdin payload: skill file + existing IOC list separated by clearly
:: labelled sections. The earlier implementation passed both as `--file
:: <path>` flags, but per `claude --help` and Anthropic auth docs, `--file`
:: is for downloading server-side file RESOURCES by ID (file_abc:doc.txt
:: format) -- engaging that path on a local file demands an undocumented
:: CLAUDE_CODE_SESSION_ACCESS_TOKEN that normal `claude /login` users
:: don't have. stdin pipe is the documented headless context path. (#90)
set "CTI_STDIN=%TEMP%\dz_cti_stdin_%IOC_GUID%.txt"
(
    echo ==== BEGIN SENTINEL-X CTI SKILL ^(reference^) ====
    type "%CTI_SKILL_PATH%"
    echo.
    echo ==== END SKILL ====
    echo.
    echo ==== BEGIN EXISTING IOCS ^(do NOT duplicate^) ====
    if exist "%EXISTING_IOCS%" type "%EXISTING_IOCS%"
    echo ==== END EXISTING IOCS ====
) > "%CTI_STDIN%" 2>nul

:: Call Claude Code with the CTI skill context + dedup list piped via stdin.
:: Prompt references the SKILL / EXISTING IOCS sections of the stdin input.
claude -p "You are operating as the SENTINEL-X CTI Skill provided in the SKILL section of the stdin input below. Today is %date%. Analyze the CURRENT threat landscape (2025-2026) for Windows 10/11 endpoints. IMPORTANT: Output ONLY NEW TTPs that are NOT already in the EXISTING IOCS section of the stdin input. Do not duplicate existing detections. Output a structured list of up to 20 NEW TTPs as the skill's delimited_batch_export. For each TTP provide: MITRE_ID, Name, Detection_Method (registry key, event ID, file path, process name, named pipe, or WMI query), Detection_Value (the exact IOC string), Severity (CRITICAL/WARNING/INFO), and Actor (threat group). Format each row pipe-delimited as: MITRE_ID|Name|Detection_Method|Detection_Value|Severity|Actor -- a trailing Source and Confidence field pair is accepted and will be trimmed. No headers, no prose before or between the rows. If the skill mandates SIEM starter queries (SPL/KQL), output them only AFTER a final marker line that is exactly: ==== SIEM QUERIES ==== and they will be saved separately for analysts." < "%CTI_STDIN%" > "%TTP_OUTPUT%" 2>&1

if exist "%CTI_STDIN%" del "%CTI_STDIN%" >nul 2>&1
if exist "%EXISTING_IOCS%" del "%EXISTING_IOCS%" >nul 2>&1

if %errorlevel% neq 0 (
    echo  [WARN] Claude Code returned an error. Using existing TTP checks.
    goto :skip_ttp_update
)

rem Defensive: if a Claude CLI version ever re-routes stdin headless calls
rem through the resource-fetch path, the same TOKEN error would land in
rem TTP_OUTPUT. Keep the detector but redirect users to the documented
rem alternatives (stdin path is already in use; -importTTP bypasses the
rem CLI entirely).
findstr /c:"CLAUDE_CODE_SESSION_ACCESS_TOKEN" "%TTP_OUTPUT%" >nul 2>&1
if not errorlevel 1 (
    echo  [ERROR] Claude Code CLI rejected the request citing CLAUDE_CODE_SESSION_ACCESS_TOKEN.
    echo          This script uses stdin ^(the documented headless context path^), so this
    echo          shouldn't happen with current Claude Code releases. To proceed:
    echo            %SCRIPT_FILE% -importTTP ^<file^>
    echo          ^(skip the CLI entirely; same sanitizer + IOC merge pipeline^)
    del "%TTP_OUTPUT%" >nul 2>&1
    goto :skip_ttp_update
)
findstr /i /c:"please run /login" /c:"not authenticated" /c:"not logged in" "%TTP_OUTPUT%" >nul 2>&1
if not errorlevel 1 (
    echo  [ERROR] Claude Code CLI is not authenticated. Run `claude` interactively
    echo          first to log in, or use:  %SCRIPT_FILE% -importTTP ^<file^>  instead.
    del "%TTP_OUTPUT%" >nul 2>&1
    goto :skip_ttp_update
)

if not exist "%TTP_OUTPUT%" (
    echo  [WARN] No output from CTI skill. Using existing checks.
    goto :skip_ttp_update
)

:sanitize_ttp_output
:: ====================================================================
:: SANITIZE CTI OUTPUT: drop any row whose Detection_Value contains
:: shell or PowerShell metacharacters, to prevent code injection when
:: the value is later emitted into TTP_BLOCKS or merged into the IOC
:: source files. Applies identically to LLM-generated rows (-updateTTP)
:: and user-supplied import files (-importTTP) -- both are untrusted.
:: Metachars are expressed as [char] codes in the PS below so we never
:: have to escape them through CMD.
::   Blocked char codes: 34 39 96 36 59 124 38 60 62 40 41 123 125 94
::   (double/single/backtick quotes, dollar, semicolon, pipe, amp,
::    angle brackets, parens, braces, caret)
:: ====================================================================
:: SENTINEL-X skill 1.5.0+ mandates SIEM starter queries (at least one SPL
:: and one KQL) in every response. The -updateTTP prompt channels them
:: below a literal '==== SIEM QUERIES ====' marker line; save that section
:: verbatim as an analyst artifact (never parsed or executed by this
:: script), then sanitize only the rows above the marker. Applies to the
:: -importTTP path too so a skill-generated file imports identically.
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$src=$env:TTP_OUTPUT; $dst=Join-Path $env:OUTDIR ('ThreatLists\siem_queries_' + $env:TTP_TODAY + '.txt'); $lines=@(Get-Content -LiteralPath $src -ErrorAction SilentlyContinue); $ix=-1; for($i=0;$i -lt $lines.Count;$i++){ if($lines[$i] -match '^\s*=+\s*SIEM QUERIES\s*=+\s*$'){ $ix=$i; break } }; if($ix -ge 0){ if($ix -lt ($lines.Count-1)){ $q=$lines[($ix+1)..($lines.Count-1)] } else { $q=@() }; if($q.Count -gt 0){ Set-Content -LiteralPath $dst -Value $q -Encoding UTF8; Write-Output ('  [OK] SIEM starter queries saved for analysts: '+$dst) } else { Write-Output '  [INFO] SIEM QUERIES marker present but section empty.' }; if($ix -gt 0){ Set-Content -LiteralPath $src -Value $lines[0..($ix-1)] -Encoding ASCII } else { Set-Content -LiteralPath $src -Value @() -Encoding ASCII } }"

:: Ensure IOC_GUID is set (the -importTTP path skips the earlier
:: EXISTING_IOCS computation that sets it).
if not defined IOC_GUID (
    for /f "usebackq delims=" %%g in (`powershell -NoProfile -NonInteractive -Command "[guid]::NewGuid().ToString('N')"`) do set "IOC_GUID=%%g"
)
if not defined IOC_GUID set "IOC_GUID=%RANDOM%%RANDOM%%RANDOM%"
set "TTP_SANITIZER_REPORT=%TEMP%\ttp_sanitize_%IOC_GUID%.log"
:: Note: %PWSH% is not resolved until later in setup; use plain 'powershell' here.
powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "$src=$env:TTP_OUTPUT; $lines=Get-Content -LiteralPath $src -ErrorAction SilentlyContinue; $allow=@('registry key','event id','process name','file path','named pipe','wmi query'); $bad=[char[]]@(34,39,96,36,59,124,38,60,62,40,41,123,125,94); $safe=New-Object System.Collections.Generic.List[string]; $sample=New-Object System.Collections.Generic.List[string]; $dropFields=0; $norm8=0; $dropLen=0; $dropMethod=0; $dropMeta=0; $dropAscii=0; foreach($l in $lines){ if(-not $l -or $l.Trim() -eq ''){continue}; $p=$l -split '\|'; if($p.Count -ne 6 -and $p.Count -ne 8){$dropFields++; if($sample.Count -lt 3){$sample.Add('  - wrong field count: '+($l.Substring(0,[math]::Min(120,$l.Length))))}; continue}; if($p.Count -eq 8){$norm8++; $l=($p[0..5] -join '|')}; $m=$p[2].Trim().ToLower(); $v=$p[3].Trim(); if($v.Length -eq 0 -or $v.Length -gt 260){$dropLen++; if($sample.Count -lt 3){$sample.Add('  - length out of range: '+($l.Substring(0,[math]::Min(120,$l.Length))))}; continue}; if($allow -notcontains $m){$dropMethod++; if($sample.Count -lt 3){$sample.Add('  - method ['+$m+'] not in allowlist: '+($l.Substring(0,[math]::Min(120,$l.Length))))}; continue}; if($v.IndexOfAny($bad) -ne -1){$dropMeta++; if($sample.Count -lt 3){$sample.Add('  - shell metacharacter in value: '+($l.Substring(0,[math]::Min(120,$l.Length))))}; continue}; if($v -notmatch '^[\x20-\x7E]+$'){$dropAscii++; if($sample.Count -lt 3){$sample.Add('  - non-ASCII printable in value: '+($l.Substring(0,[math]::Min(120,$l.Length))))}; continue}; $safe.Add($l) }; Set-Content -LiteralPath $src -Value $safe -Encoding ASCII; $totalDrop = $dropFields + $dropLen + $dropMethod + $dropMeta + $dropAscii; Write-Output ('  [SANITIZE] Kept: '+$safe.Count+'  Dropped: '+$totalDrop); if ($norm8 -gt 0) { Write-Output ('  [SANITIZE] 8-field skill rows trimmed to 6 - source/confidence dropped: '+$norm8) }; if ($totalDrop -gt 0) { Write-Output ('  [SANITIZE]   - wrong field count   : '+$dropFields); Write-Output ('  [SANITIZE]   - length out of range : '+$dropLen); Write-Output ('  [SANITIZE]   - method not allowlist: '+$dropMethod); Write-Output ('  [SANITIZE]   - shell metacharacter : '+$dropMeta); Write-Output ('  [SANITIZE]   - non-ASCII printable : '+$dropAscii) }; if ($safe.Count -eq 0 -and $sample.Count -gt 0) { Write-Output '  [SANITIZE] First dropped row(s) (first 120 chars):'; $sample | ForEach-Object { Write-Output $_ } }" > "%TTP_SANITIZER_REPORT%" 2>&1
type "%TTP_SANITIZER_REPORT%"
del "%TTP_SANITIZER_REPORT%" >nul 2>&1

:: Abort the update if nothing survived sanitization
:: (use file size: ~za resolves to a plain numeric byte count with no prefix)
set "TTP_SAFE_SIZE=0"
for %%a in ("%TTP_OUTPUT%") do set "TTP_SAFE_SIZE=%%~za"
if "%TTP_SAFE_SIZE%"=="0" (
    echo  [WARN] CTI output failed sanitization ^(all rows dropped^). Skipping update.
    del "%TTP_OUTPUT%" >nul 2>&1
    goto :skip_ttp_update
)

echo  [OK] CTI intelligence retrieved. Generating detection blocks...

:: Parse the TTP output and generate batch detection commands
:: Each line: MITRE_ID|Name|Detection_Method|Detection_Value|Severity|Actor
:: INCREMENTAL: Append to existing TTP_BLOCKS if present, don't overwrite
if not exist "%TTP_BLOCKS%" (
    (
        echo @echo off
        echo :: ====================================================================
        echo :: AUTO-GENERATED TTP DETECTION BLOCKS
        echo :: Source: SENTINEL-X CTI Skill via Claude Code
        echo :: Re-generate: doze_sec.bat -updateTTP
        echo :: ====================================================================
        echo echo.^>^> "%%REPORT%%"
        echo echo --- [CTI-AUTO] Auto-Generated TTP Checks from SENTINEL-X ---^>^> "%%REPORT%%"
    ) > "%TTP_BLOCKS%"
)
echo :: --- Update: %date% %time% --->> "%TTP_BLOCKS%"

:: Process each TTP row via tools/ttp_merge.ps1. Closes #77/#78/#79: emits
:: detection blocks for all six Detection_Method types (registry key, event
:: ID, process name, file path, named pipe, wmi query), merges values into
:: the matching ioc_*.txt (including ioc_registry.txt -- #78), and appends
:: a row to ttp_manifest.txt for every new MITRE_ID (#79). The inline
:: `for /f ... do (...)` loop that lived here previously is a CMD-escape
:: minefield (see PR #80 commit msg) and was the fix-it-once-and-it-breaks-
:: somewhere-else pattern the PowerShell helper exists to escape.
:: NOTE: this runs before the main setup block sets %PWSH%, so use plain
:: `powershell` here. SCRIPT_DIR is already set (captured before the parse loop).
:: Write IOC + manifest merges ONLY to the audit's runtime ThreatLists at
:: %OUTDIR%\ThreatLists (seeded just above), so the next IOC sweep sees them
:: immediately. The repo's shipped ThreatLists/ is a hand-curated baseline and
:: is deliberately NOT written here -- earlier builds mirrored writes back into
:: the checkout, which dirtied `git pull` and let non-discriminating CTI-AUTO
:: indicators leak into the committed baseline. Curation now lives upstream
:: (the threat-intel skill), not in -updateTTP's runtime output.
set "_TTPOK="
if exist "%SCRIPT_DIR%tools\ttp_merge.ps1" (
    powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ttp_merge.ps1" -TtpOutput "%TTP_OUTPUT%" -BlocksFile "%TTP_BLOCKS%" -ThreatListsDir "%OUTDIR%\ThreatLists"
    if not errorlevel 1 set "_TTPOK=1"
) else (
    echo  [WARN] tools\ttp_merge.ps1 not found -- TTP detection blocks, IOC merge, and ttp_manifest.txt update all skipped.
)
:: "[OK] Generated" printed whatever happened above: after the missing-tool
:: line, and after a merge that failed. It is said only when the merge
:: exited 0 and the blocks file is there.
if defined _TTPOK if not exist "%TTP_BLOCKS%" set "_TTPOK="
if defined _TTPOK echo  [OK] TTP merge finished: %TTP_BLOCKS%
if defined _TTPOK echo  [*] Auto-generated checks will execute during Section 18.
if not defined _TTPOK echo  [WARN] TTP detection blocks were NOT generated -- the merge did not finish; the audit runs with the lists it already had.
set "_TTPOK="
echo.

:: Remove the sanitized CTI response; keeping it serves no purpose
:: and leaks content from other runs if the folder is later shared.
if exist "%TTP_OUTPUT%" del "%TTP_OUTPUT%" >nul 2>&1

:skip_ttp_update

:: ====================================================================
:: [INIT 1/14] TEMP EXECUTION DETECTION (Exit code 5)
:: ====================================================================
:: Prevent running from TEMP - TEMP is one of the first paths wiped by
:: cleanup operations and can cause the script to self-delete mid-run.
rem SCRIPT_DIR was captured before the switch-parsing loop (see the note there).
set "SCRIPT_DIR_TRIMMED=%SCRIPT_DIR:~0,-1%"

if /i "%SCRIPT_DIR_TRIMMED%"=="%TEMP%" goto :err_tempdir
if /i "%SCRIPT_DIR_TRIMMED%"=="%TMP%"  goto :err_tempdir

:: Normalize for comparison - TEMP can be expressed via different env vars
for /f "usebackq" %%a in (`echo %TEMP%`) do set "TEMP_NORM=%%a"
if /i "%SCRIPT_DIR_TRIMMED%"=="%TEMP_NORM%" goto :err_tempdir

echo %C_GREEN%[INIT 1/14]%C_RESET% Execution path: OK (not running from TEMP)
goto :tempcheck_done
:err_tempdir
echo.
echo  %C_RED%[EXIT 5]%C_RESET% This script is running from the TEMP directory.
echo  This is not allowed. Move the script to a permanent location
echo  such as your Desktop or C:\Tools\ and run it from there.
echo.
set "EXIT_CODE=5"
goto :fatal_preinit_exit
:tempcheck_done

:: Refuse to run without the tools\ folder next to the script. A stray copy
:: of this .bat (e.g. one shadowing from C:\Windows\System32 when invoked by
:: bare name in an elevated prompt) has no helpers: every tools\*.ps1 call
:: fails, INIT 13 parses PowerShell's error banner as data ("Free: Copyright
:: bytes"), and the HTML report never generates. Fail loudly instead.
if exist "%SCRIPT_DIR%tools\select_lines.ps1" goto :toolscheck_done
echo.
echo  %C_RED%[EXIT 1]%C_RESET% No tools\ folder found next to this script:
echo     %SCRIPT_DIR%
echo  doze_sec needs its tools\ and ThreatLists\ folders in the SAME
echo  directory as the .bat. Two common causes:
echo    - a stray copy of doze_sec.bat is shadowing the real one (e.g. in
echo      C:\Windows\System32); delete the stray copy, then run from the checkout.
echo    - you downloaded only the .bat; get the full release instead.
echo  Then run from the script's own directory, e.g.:
echo     cd /d C:\path\to\doze_sec ^&^& doze_sec.bat
echo.
set "EXIT_CODE=1"
goto :fatal_preinit_exit
:toolscheck_done

:: ====================================================================
:: EARLY PATH AND POWERSHELL SETUP
:: (Must happen before any PS calls or report file creation)
:: ====================================================================
:: OUTDIR was decided once, after the argument parse; not again here, so the
:: handlers above and the audit below cannot write to two different folders.
if not exist "%OUTDIR%"             mkdir "%OUTDIR%"
if not exist "%OUTDIR%\SmartData"   mkdir "%OUTDIR%\SmartData"
if not exist "%OUTDIR%\EventExports" mkdir "%OUTDIR%\EventExports"
if not exist "%OUTDIR%\ThreatLists" mkdir "%OUTDIR%\ThreatLists"

:: Seed runtime ThreatLists from the repo's shipped baseline (closes #106).
:: %OUTDIR%\ThreatLists is the live copy from this run forward -- INIT 10/14
:: writes freshness headers + upstream fetches here, Section 18 reads here.
:: The repo's ThreatLists/ stays as the read-only shipped baseline; -updateTTP
:: writes its merges only to %OUTDIR%\ThreatLists, never back into the checkout.
:: This copy is per-file so users can hand-edit individual runtime files
:: without them being overwritten on subsequent runs.
:: Reconcile the runtime lists with the release baseline (tools\threat_list_seed.ps1):
:: a copy older than or forked from the shipped file is replaced and reported;
:: an -updateTTP refresh newer than the release is kept. Copy-if-missing alone
:: left a per-user copy of ioc_registry.txt behind the |BadValue column, and it
:: reported UAC ON and LSASS PPL ON as registry IOCs (2026-09-24).
if exist "%SCRIPT_DIR%tools\threat_list_seed.ps1" (
    powershell -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\threat_list_seed.ps1" -ShippedDir "%SCRIPT_DIR%ThreatLists" -RuntimeDir "%OUTDIR%\ThreatLists" > "%TEMP%\dz_seed.txt" 2>&1
) else (
    for %%f in (ioc_processes.txt ioc_named_pipes.txt ioc_services.txt ioc_registry.txt ioc_file_paths.txt ioc_scheduled_tasks.txt ioc_domains.txt ioc_hashes.txt ioc_lolbins.txt ttp_manifest.txt) do (
        if not exist "%OUTDIR%\ThreatLists\%%f" if exist "%SCRIPT_DIR%ThreatLists\%%f" copy /y "%SCRIPT_DIR%ThreatLists\%%f" "%OUTDIR%\ThreatLists\" >nul 2>&1
        if exist "%OUTDIR%\ThreatLists\%%f" attrib -r "%OUTDIR%\ThreatLists\%%f" >nul 2>&1
    )
)

:: ---- Compute TIMESTAMP first (needed by changelog, undo, and report filenames) ----
:: If invoked through the self-tee wrapper, DOZE_LOG_TS is already set in the
:: parent process env -- reuse it so AuditConsole_<TS>.log, SecurityReport_<TS>.txt,
:: ChangeLog_<TS>.txt, and Undo_<TS>.bat all share the same <TS>. (closes #94)
if defined DOZE_LOG_TS (
    set "TIMESTAMP=%DOZE_LOG_TS%"
) else (
    rem Locale-independent timestamp, same source as the self-tee wrapper
    rem above. The old wmic derivation is gone: wmic does not exist on
    rem Win11 24H2+ / Server 2025, and the date/time slicing fallback was
    rem locale-dependent and mangled the filename on such systems.
    for /f "usebackq" %%t in (`powershell -NoProfile -NonInteractive -Command "Get-Date -Format yyyyMMdd_HHmmss" 2^>nul`) do set "TIMESTAMP=%%t"
    rem Last-ditch fallback: a collision-resistant name rather than garbage.
    if not defined TIMESTAMP set "TIMESTAMP=NODATE_!RANDOM!_!RANDOM!"
)

:: A timestamp another run's files already carry is never reused: ChangeLog_
:: and Undo_ are created with ">", so reusing one overwrites the record of what
:: that run changed and how to undo it. Leftover console-log settings from an
:: interrupted run were the known way in (guarded at the top); this holds
:: whatever the way.
set "DZ_TS_TAKEN="
if exist "%OUTDIR%\ChangeLog_!TIMESTAMP!.txt" set "DZ_TS_TAKEN=!TIMESTAMP!"
if exist "%OUTDIR%\Undo_!TIMESTAMP!.bat" set "DZ_TS_TAKEN=!TIMESTAMP!"
if exist "%OUTDIR%\SecurityReport_!TIMESTAMP!.txt" set "DZ_TS_TAKEN=!TIMESTAMP!"
if defined DZ_TS_TAKEN set "TIMESTAMP=!TIMESTAMP!_r!RANDOM!!RANDOM!"

:: ---- Initialize Undo script and Change Log --------------------------
set "CHANGELOG=%OUTDIR%\ChangeLog_!TIMESTAMP!.txt"
set "UNDO_BAT=%OUTDIR%\Undo_!TIMESTAMP!.bat"
echo @echo off> "!UNDO_BAT!"
echo :: ==================================================================>> "!UNDO_BAT!"
echo :: WIN11_SecurityAudit -- UNDO SCRIPT>> "!UNDO_BAT!"
(echo :: Generated: !TIMESTAMP!)>> "!UNDO_BAT!"
echo :: Run AS ADMINISTRATOR to reverse changes made by the audit script.>> "!UNDO_BAT!"
echo :: Only changes that are NOT security improvements are listed here.>> "!UNDO_BAT!"
echo :: Security-improving changes (Defender, UAC, etc.) are intentional>> "!UNDO_BAT!"
echo :: and must be reversed manually if desired.>> "!UNDO_BAT!"
echo :: ==================================================================>> "!UNDO_BAT!"
echo.>> "!UNDO_BAT!"
echo echo Reversing WIN11_SecurityAudit changes...>> "!UNDO_BAT!"
echo.>> "!UNDO_BAT!"

echo WIN11_SecurityAudit v%SCRIPT_VERSION% -- Change Log> "!CHANGELOG!"
(echo Run: !TIMESTAMP!)>> "!CHANGELOG!"
echo Host: %COMPUTERNAME%>> "!CHANGELOG!"
echo ================================================================>> "!CHANGELOG!"
echo.>> "!CHANGELOG!"
echo NOTE: Security-improving changes the script recommends applying>> "!CHANGELOG!"
echo are NOT tracked here -- only changes the script made automatically.>> "!CHANGELOG!"
echo.>> "!CHANGELOG!"

set "REPORT=%OUTDIR%\SecurityReport_!TIMESTAMP!.txt"
set "REPORT_HTML=%OUTDIR%\SecurityReport_!TIMESTAMP!.html"
rem Findings ledger (finding #4 Option B): the single record every finding
rem appends to via :dz_finding. Consumers migrate to it in later PRs.
set "LEDGER=%OUTDIR%\SecurityReport_!TIMESTAMP!.ledger"
del "%LEDGER%" 2>nul
set "PSRUN=%TEMP%\AuditPS_!TIMESTAMP!.ps1"
set "SCRIPT_CHANGED=0"

:: Locate PowerShell
:: Every PowerShell this script starts runs -NoProfile -NonInteractive, the
:: flag BEFORE -File or -Command (after -File PowerShell hands it to the
:: script). Every helper's output goes to the report, nul or a pipe, so a
:: question it asked would wait where nobody sees it; with the flag it fails
:: at once. tools\lint_noninteractive.ps1 enforces it on every launch.
where powershell >nul 2>&1
if %errorlevel% equ 0 (
    set "PWSH=powershell"
) else (
    if exist "%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe" (
        set "PWSH=%SystemRoot%\System32\WindowsPowerShell\v1.0\powershell.exe"
    ) else (
        echo [FATAL] PowerShell not found. Cannot continue.
        set "EXIT_CODE=1"
        goto :fatal_preinit_exit
    )
)

:: ====================================================================
:: [INIT 2/14] ADMINISTRATOR RIGHTS DETECTION
:: ====================================================================
net session >nul 2>&1
if %errorlevel% neq 0 (
    echo.
    echo  %C_BOLD%%C_RED%[FATAL] Must be run as Administrator.%C_RESET%
    echo  Right-click the script and choose "Run as administrator".
    echo.
    set "EXIT_CODE=1"
    goto :fatal_preinit_exit
)
echo %C_GREEN%[INIT 2/14]%C_RESET% Administrator privileges: OK

:: ---- Create report header (admin confirmed, report is safe to write) ----
if "%SELFTEST_MODE%"=="1" echo *** TEST RUN -- every finding below was planted by the test harness ***>> "%REPORT%"
if "%SELFTEST_MODE%"=="1" echo *** This is NOT an audit of this machine. Real audit reports live in the ***>> "%REPORT%"
if "%SELFTEST_MODE%"=="1" echo *** parent directory. Produced by tests\detection_selftest.ps1.          ***>> "%REPORT%"
if "%SELFTEST_MODE%"=="1" echo ***********************************************************************>> "%REPORT%"
if "%READONLY_MODE%"=="1" echo *** READ-ONLY RUN -- this audit makes no changes outside %OUTDIR% and the temp folder, and no network connections ***>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
(echo   WIN11 SECURITY FORENSIC AUDIT  v%SCRIPT_VERSION%)>> "%REPORT%"
echo   Generated : %date%  %time%>> "%REPORT%"
echo   Host      : %COMPUTERNAME%>> "%REPORT%"
echo   User      : %USERNAME%>> "%REPORT%"
echo   Domain    : %USERDOMAIN%>> "%REPORT%"
(echo   Script    : %SCRIPT_PATH%)>> "%REPORT%"
echo   PS Engine : %PWSH%>> "%REPORT%"
(echo   Switches  : Dev=%DEV_MODE%  Resume=%RESUME_MODE%  SkipSRP=%SKIP_SRP%  ReadOnly=%READONLY_MODE%  IsAdmin=1)>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
echo.>> "%REPORT%"
if exist "%DZ_LOCK_NOTE%" type "%DZ_LOCK_NOTE%">> "%REPORT%"
if defined DZ_TS_TAKEN echo  [INFO] Files named with timestamp %DZ_TS_TAKEN% already existed in the output folder -- another run's ChangeLog, Undo file or report. This run's files carry %TIMESTAMP% instead, so none of that run's files was overwritten; its console log, if any, is named on the Console log line.>> "%REPORT%"
del "%DZ_LOCK_NOTE%" 2>nul
:: ---- Can this machine run the audit's PowerShell helpers? --------------
:: Every helper and every staged block runs as powershell -ExecutionPolicy
:: Bypass -File. An execution policy set by Group Policy (MachinePolicy or
:: UserPolicy) OVERRIDES Bypass, and AppLocker or WDAC run PowerShell in
:: ConstrainedLanguage. Either way a refused helper writes no marker, no
:: marker reads OK, and the sections said CLEAN for checks that never ran.
:: Probe once, before the checks, and refuse to run blind.
:: A Group Policy RemoteSigned or Unrestricted policy lets an UNMARKED script
:: run, which is all the probe used to prove about itself. A copy unzipped
:: from a download carries the Mark of the Web on its files: RemoteSigned
:: refuses each marked helper, Unrestricted stops to ask about each one where
:: nobody sees the question. The probe now reads every helper's mark, and
:: runs -NonInteractive (as do the helpers that run before it) so a question
:: fails at once instead of hanging the audit.
echo --- PowerShell script execution (can this machine run the audit's helper scripts?) --->> "%REPORT%"
echo  Command: powershell -Command "Get-ExecutionPolicy -List">> "%REPORT%"
echo  Command: powershell -Command "Get-ChildItem -LiteralPath '%SCRIPT_DIR:'=''%tools' -Filter *.ps1 | Get-Item -Stream Zone.Identifier -ErrorAction SilentlyContinue | Select-Object FileName, @{n='ZoneId'; e={@(Get-Content -LiteralPath $_.FileName -Stream Zone.Identifier) -match 'ZoneId'}}">> "%REPORT%"
del "%TEMP%\dz_exec_state.txt" 2>nul
del "%TEMP%\dz_exec_motw.txt" 2>nul
del "%TEMP%\dz_exec_motw_lines.txt" 2>nul
set "EXEC_STATE="
set "EXEC_MODE="
set "EXEC_MOTW="
set "EXEC_REFUSED=0"
if not exist "%SCRIPT_DIR%tools\exec_probe.ps1" goto :exec_probe_missing
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\exec_probe.ps1" -StateFile "%TEMP%\dz_exec_state.txt" -MotwFile "%TEMP%\dz_exec_motw.txt" -MotwLinesFile "%TEMP%\dz_exec_motw_lines.txt" >nul 2>&1
if exist "%TEMP%\dz_exec_state.txt" set /p EXEC_STATE=<"%TEMP%\dz_exec_state.txt"
del "%TEMP%\dz_exec_state.txt" 2>nul
if exist "%TEMP%\dz_exec_motw.txt" set /p EXEC_MOTW=<"%TEMP%\dz_exec_motw.txt"
del "%TEMP%\dz_exec_motw.txt" 2>nul
if "%EXEC_STATE%"=="ok|FullLanguage" goto :exec_probe_ran
echo.>> "%REPORT%"
echo *** AUDIT NOT PERFORMED -- PowerShell will not run this audit's helper scripts on this machine ***>> "%REPORT%"
if "%EXEC_STATE%"=="" goto :exec_refused
set "EXEC_MODE=%EXEC_STATE:ok|=%"
echo  Scripts run here, but in %EXEC_MODE% mode, not FullLanguage: AppLocker or WDAC has locked PowerShell down, and the .NET calls the checks rely on are blocked.>> "%REPORT%"
echo  [STOP] PowerShell runs in %EXEC_MODE% mode on this machine -- the checks cannot run.
goto :exec_blind
:exec_refused
set "EXEC_REFUSED=1"
echo  PowerShell refused to run a script file here. An execution policy set by Group Policy, MachinePolicy or UserPolicy, overrides -ExecutionPolicy Bypass; AppLocker or WDAC script rules, or an antivirus product, can also block scripts.>> "%REPORT%"
echo  [STOP] PowerShell refused to run the audit's helper scripts on this machine.
goto :exec_blind
:exec_probe_ran
:: The probe ran in FullLanguage. Its Mark of the Web verdict decides, and a
:: verdict that is missing or anything but ok blocks: never an OK default.
if "%EXEC_MOTW%"=="ok" goto :exec_probe_ok
set "EXEC_BANNER=0"
if exist "%TEMP%\dz_exec_motw_lines.txt" findstr /l /b /c:"*** AUDIT NOT PERFORMED" "%TEMP%\dz_exec_motw_lines.txt" >nul 2>&1 && set "EXEC_BANNER=1"
if "%EXEC_BANNER%"=="0" echo.>> "%REPORT%"
if "%EXEC_BANNER%"=="0" echo *** AUDIT NOT PERFORMED -- the script-policy probe ran but did not say which helper scripts PowerShell will run ***>> "%REPORT%"
if exist "%TEMP%\dz_exec_motw_lines.txt" type "%TEMP%\dz_exec_motw_lines.txt">> "%REPORT%"
echo  [STOP] PowerShell will not run some of the audit's helper scripts on this machine -- usually the Mark of the Web on a copy unzipped from a download.
:exec_blind
del "%TEMP%\dz_exec_motw_lines.txt" 2>nul
echo  What PowerShell reports for this machine:>> "%REPORT%"
:: Read from the registry, where Group Policy stores it, not through PowerShell:
:: under AllSigned even a -Command can stop at an interactive "untrusted
:: publisher" prompt while it loads a module.
set "EP_MACHINE=not set"
set "EP_USER=not set"
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /v ExecutionPolicy 2^>nul ^| findstr /i "ExecutionPolicy"') do set "EP_MACHINE=%%a"
for /f "tokens=3" %%a in ('reg query "HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /v ExecutionPolicy 2^>nul ^| findstr /i "ExecutionPolicy"') do set "EP_USER=%%a"
:: Group Policy's "Turn on Script Execution" set to Disabled writes EnableScripts=0,
:: which is Restricted whatever ExecutionPolicy holds.
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /v EnableScripts 2^>nul ^| findstr /i "EnableScripts"') do if "%%a"=="0x0" set "EP_MACHINE=Restricted (EnableScripts=0)"
for /f "tokens=3" %%a in ('reg query "HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell" /v EnableScripts 2^>nul ^| findstr /i "EnableScripts"') do if "%%a"=="0x0" set "EP_USER=Restricted (EnableScripts=0)"
echo     MachinePolicy = %EP_MACHINE%   [HKLM\SOFTWARE\Policies\Microsoft\Windows\PowerShell]>> "%REPORT%"
echo     UserPolicy    = %EP_USER%   [HKCU\SOFTWARE\Policies\Microsoft\Windows\PowerShell]>> "%REPORT%"
if defined EXEC_MODE echo     LanguageMode  = %EXEC_MODE%>> "%REPORT%"
if not "%EXEC_REFUSED%"=="1" goto :exec_blind_tail
:: PowerShell refused even the probe, so count the marked helpers in cmd: a
:: Zone.Identifier stream naming zone 3 or 4 (internet, restricted sites),
:: the zones PowerShell treats as downloaded. Printed after the policy
:: evidence, and named as the cause only under a policy that checks it.
set "EXEC_MOTW_N=0"
set "EXEC_PS1_N=0"
for %%m in ("%SCRIPT_DIR%tools\*.ps1") do set /a EXEC_PS1_N+=1
:: 2>nul comes first so a helper with no stream, whose < fails, prints nothing.
:: A mark counts only with its [ZoneTransfer] header, as Windows reads it.
for %%m in ("%SCRIPT_DIR%tools\*.ps1") do 2>nul findstr /i /r /c:"^ *ZoneId *= *[34] *$" <"%%~fm:Zone.Identifier" >nul && 2>nul findstr /i /l /c:"[ZoneTransfer]" <"%%~fm:Zone.Identifier" >nul && set /a EXEC_MOTW_N+=1
if not "%EXEC_MOTW_N%"=="0" echo  Mark of the Web: %EXEC_MOTW_N% of the %EXEC_PS1_N% helper scripts in tools are marked as downloaded from the internet.>> "%REPORT%"
set "EP_EFF=%EP_USER%"
if not "%EP_MACHINE%"=="not set" set "EP_EFF=%EP_MACHINE%"
set "EP_MOTW=0"
if /i "%EP_EFF%"=="RemoteSigned" set "EP_MOTW=1"
if /i "%EP_EFF%"=="Unrestricted" set "EP_MOTW=1"
if not "%EXEC_MOTW_N%"=="0" if "%EP_MOTW%"=="1" echo  Under that policy the mark is why PowerShell would not run them. A copy made by tools\make_usb_stick.ps1 never carries it.>> "%REPORT%"
if "%SCRIPT_DIR:~0,2%"=="\\" echo  This copy runs from a network path. Windows can place a network share in the Internet zone, where such a policy treats every script as downloaded. Copy it to a local folder or a stick.>> "%REPORT%"
:exec_blind_tail
echo  Running anyway would print CLEAN for checks that never ran, so nothing was audited.>> "%REPORT%"
echo  Ask whoever manages this machine to allow it, or run the audit on a machine you control.>> "%REPORT%"
echo  See docs\second-machine.md in the doze_sec folder.>> "%REPORT%"
echo  [STOP] Nothing was audited -- running anyway would print CLEAN for checks that never ran.
echo  [STOP] See the top of %REPORT% and docs\second-machine.md.
set "EXEC_BLOCKED=1"
set "EXIT_CODE=1"
goto :end_script
:exec_probe_missing
echo *** AUDIT NOT PERFORMED -- tools\exec_probe.ps1 is missing: this copy of doze_sec is incomplete ***>> "%REPORT%"
echo  Copy the whole doze_sec folder, including tools, tests and ThreatLists, and run again.>> "%REPORT%"
echo  [STOP] tools\exec_probe.ps1 is missing -- this copy of doze_sec is incomplete. Nothing was audited.
set "EXEC_BLOCKED=1"
set "EXIT_CODE=1"
goto :end_script
:outdir_guard_blind
echo *** AUDIT NOT PERFORMED -- the output folder C:\SecurityAudit was not checked ***>> "%REPORT%"
echo  tools\outdir_guard.ps1 gave no answer, so nothing says that only administrators can write to the folder this audit reads its lists from and runs a file in.>> "%REPORT%"
echo  If tools\outdir_guard.ps1 is missing, copy the whole doze_sec folder again, including tools, tests and ThreatLists.>> "%REPORT%"
echo  If it is there, an antivirus product or a policy on this PC stopped it. Report this line; do not work around it.>> "%REPORT%"
echo  [STOP] tools\outdir_guard.ps1 gave no answer -- the output folder was not checked. Nothing was audited.
set "DZ_GUARD_BLIND=1"
set "EXEC_BLOCKED=1"
set "EXIT_CODE=1"
goto :end_script
:exec_probe_ok
echo [OK] PowerShell runs this audit's helper scripts (FullLanguage; the execution policy allows them).>> "%REPORT%"
if exist "%TEMP%\dz_exec_motw_lines.txt" type "%TEMP%\dz_exec_motw_lines.txt">> "%REPORT%"
del "%TEMP%\dz_exec_motw_lines.txt" 2>nul
echo.>> "%REPORT%"
:: The output-folder guard ran before the report existed: its lines go in
:: here. No answer from it while PowerShell DOES run helper scripts is a
:: copy with the tool missing, or a failure nobody has seen: never a pass.
if "%DZ_GUARD_STATE%"=="DZ_NOGUARD" goto :outdir_guard_blind
:: A guard call that renamed an unsafe folder aside (this run's, the
:: console-log wrapper's, or an earlier run that stopped before this line)
:: left its note in the NEW folder, which only administrators can write.
:: It is deleted only after it is in the report and the ledger.
if "%DZ_GUARD_STATE%"=="created" set "DZ_GUARD_MOVED=C:\SecurityAudit\dz_outdir_moved.txt"
if "%DZ_GUARD_STATE%"=="ok" set "DZ_GUARD_MOVED=C:\SecurityAudit\dz_outdir_moved.txt"
if "%DZ_GUARD_STATE%"=="hardened" set "DZ_GUARD_MOVED=C:\SecurityAudit\dz_outdir_moved.txt"
if not defined DZ_GUARD_MOVED goto :outdir_guard_reported
:: A harness run stamps every finding as planted: the note waits for a real run.
if "%SELFTEST_MODE%"=="1" goto :outdir_guard_reported
if not exist "%DZ_GUARD_MOVED%" goto :outdir_guard_reported
type "%DZ_GUARD_MOVED%">> "%REPORT%"
if "%READONLY_MODE%"=="1" echo   [INFO] That rename is the one change this read-only run made outside its output folder and the temp folder.>> "%REPORT%"
echo.>> "%REPORT%"
call :dz_finding WARNING INIT AUDITGAP "The audit output folder was not one that only administrators could change - what was there was renamed aside and a new folder made, see the top of the report for its new name"
del "%DZ_GUARD_MOVED%" 2>nul
:outdir_guard_reported
:: The temporary-folder check ran before the report existed (top of this
:: file): what it found goes in here, and into the ledger. Anything but a
:: plain "fine" is said, and no answer is never a pass.
if "%DZ_TEMP_STATE%"=="ok" goto :temp_guard_reported
set "DZ_TG_ST=noanswer"
if "%DZ_TEMP_STATE%"=="remote" set "DZ_TG_ST=remote"
if "%DZ_TEMP_STATE%"=="missing" set "DZ_TG_ST=missing"
if "%DZ_TEMP_STATE%"=="stored" set "DZ_TG_ST=stored"
if not exist "%SCRIPT_DIR%tools\temp_guard.ps1" goto :temp_guard_notool
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\temp_guard.ps1" -Mode Report -State "%DZ_TG_ST%">> "%REPORT%" 2>&1
goto :temp_guard_raise
:temp_guard_notool
echo  [WARNING] The check of this account's temporary folder was NOT performed: tools\temp_guard.ps1 is missing from this copy. The audit kept its working files there without knowing where that is.>> "%REPORT%"
:temp_guard_raise
echo.>> "%REPORT%"
if "%DZ_TG_ST%"=="remote" call :dz_finding WARNING INIT AUDITGAP "This account's temporary folder was set to a network or device location - the audit did not use it and kept its working files on this PC, see the top of the report"
if "%DZ_TG_ST%"=="missing" call :dz_finding WARNING INIT AUDITGAP "This account's temporary folder was set to a folder that is not there - the audit used another folder on this PC, see the top of the report"
if "%DZ_TG_ST%"=="stored" call :dz_finding WARNING INIT AUDITGAP "This account's stored temporary-folder setting names a network or device location - see the top of the report"
if "%DZ_TG_ST%"=="noanswer" call :dz_finding WARNING INIT AUDITGAP "The check of this account's temporary folder was NOT performed - its tool gave no answer"
set "DZ_TG_ST="
:temp_guard_reported
:: The profile-folder check ran before PowerShell was first started (top of
:: this file): what it found goes in here, and into the ledger. Anything but
:: a plain "fine" is said, and no answer is never a pass.
if "%DZ_PROF_STATE%"=="ok" goto :prof_guard_reported
set "DZ_PG_ST=noanswer"
if "%DZ_PROF_STATE%"=="remote" set "DZ_PG_ST=remote"
if "%DZ_PROF_STATE%"=="missing" set "DZ_PG_ST=missing"
if not exist "%SCRIPT_DIR%tools\profile_guard.ps1" goto :prof_guard_notool
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\profile_guard.ps1" -Mode Report -State "%DZ_PG_ST%">> "%REPORT%" 2>&1
goto :prof_guard_raise
:prof_guard_notool
echo  [WARNING] The check of this account's profile folder setting was NOT performed: tools\profile_guard.ps1 is missing from this copy.>> "%REPORT%"
:prof_guard_raise
echo.>> "%REPORT%"
if "%DZ_PG_ST%"=="remote" call :dz_finding WARNING INIT AUDITGAP "This window's profile folder setting named a network or device location - the audit did not start PowerShell with it and used the folder Windows records, see the top of the report"
if "%DZ_PG_ST%"=="missing" call :dz_finding WARNING INIT AUDITGAP "This window's profile folder setting named a drive or folder that is not there - the audit used the folder Windows records, see the top of the report"
if "%DZ_PG_ST%"=="noanswer" call :dz_finding WARNING INIT AUDITGAP "The check of this account's profile folder setting was NOT performed - no answer was recorded"
set "DZ_PG_ST="
:prof_guard_reported
set "_DZ_PQ="
rem Tier 0 truthful-reporting preamble: what a clean result does and does
rem not mean, at-risk-user safety warnings, and where to get expert help.
rem In a tools\*.ps1 (not echoed into PSRUN) because it is long static text.
if exist "%SCRIPT_DIR%tools\report_safety.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\report_safety.ps1" -Mode Preamble>> "%REPORT%" 2>&1
    echo.>> "%REPORT%"
)
:: What the seed step did to the runtime ThreatLists (see
:: tools\threat_list_seed.ps1): a per-user copy older than the release read
:: UAC ON and LSASS PPL ON as registry IOCs on 2026-09-24. The reader sees
:: which lists were replaced and why.
if exist "%TEMP%\dz_seed.txt" (
    echo  ThreatLists provenance ^(runtime copies vs the release baseline^):>> "%REPORT%"
    type "%TEMP%\dz_seed.txt">> "%REPORT%"
    echo.>> "%REPORT%"
    del "%TEMP%\dz_seed.txt" 2>nul
)
echo  TABLE OF CONTENTS>> "%REPORT%"
echo  ------------------------------------------------------------------>> "%REPORT%"
echo   1. System Identity and Patch Level>> "%REPORT%"
echo   2. User Accounts and Privilege Audit>> "%REPORT%"
echo   3. Network Configuration and Live Connections>> "%REPORT%"
echo   4. Running Processes>> "%REPORT%"
echo   5. Startup and Persistence Mechanisms>> "%REPORT%"
echo   6. Scheduled Tasks>> "%REPORT%"
echo   7. Windows Services Audit>> "%REPORT%"
echo   8. Windows Firewall Configuration>> "%REPORT%"
echo   9. Windows Defender and AV Status>> "%REPORT%"
echo  10. SMB, RDP and Remote Access>> "%REPORT%"
echo  11. PowerShell Security Configuration>> "%REPORT%"
echo  12. Credential Protection and LSASS Hardening>> "%REPORT%"
echo  13. System Hardening Configuration>> "%REPORT%"
echo  14. Suspicious Files and File System Anomalies>> "%REPORT%"
echo  15. Installed Software and Driver Audit>> "%REPORT%"
echo  16. Windows Event Log Anomalies>> "%REPORT%"
echo  17. Nation-State Threat Indicators>> "%REPORT%"
echo  18. CTI-Driven IOC Sweep (SENTINEL-X)>> "%REPORT%"
echo  ------------------------------------------------------------------>> "%REPORT%"
echo.>> "%REPORT%"

echo %C_BOLD%%C_WHITE%[*] %SCRIPT_NAME% v%SCRIPT_VERSION% starting...%C_RESET%
echo %C_DIM%[*] Report: %REPORT%%C_RESET%
echo.

:: ====================================================================
:: [INIT 3/14] WINDOWS AND IE VERSION DETECTION
:: ====================================================================
echo %C_GREEN%[INIT 3/14]%C_RESET% Detecting Windows and IE version...
echo ====================================================================>> "%REPORT%"
echo  PRE-FLIGHT INITIALIZATION>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
echo.>> "%REPORT%"
echo --- [INIT 3/14] Windows and IE Version Detection --->> "%REPORT%"

:: Primary: PowerShell Get-CimInstance -- works on all Win10/11 including
:: 24H2+, where wmic is removed. One call emits Build|Version|ProductType.
echo $o=Get-CimInstance Win32_OperatingSystem -EA SilentlyContinue; if($o){('{0}^|{1}^|{2}' -f $o.BuildNumber,$o.Version,$o.ProductType)} > "%PSRUN%"
for /f "usebackq tokens=1,2,3 delims=|" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%" 2^>nul`) do (
    set "OS_BUILD=%%a"
    set "OS_VER=%%b"
    set "OS_PTYPE=%%c"
)
:: Fallback: wmic, for older hosts where CIM is somehow unavailable. On 24H2+
:: this is a harmless no-op (wmic absent -> loop body never runs).
if not defined OS_BUILD for /f "tokens=2 delims==" %%a in ('wmic os get BuildNumber /value 2^>nul') do if not "%%a"=="" set "OS_BUILD=%%a"
if not defined OS_VER for /f "tokens=2 delims==" %%a in ('wmic os get Version /value 2^>nul') do if not "%%a"=="" set "OS_VER=%%a"
if not defined OS_PTYPE for /f "tokens=2 delims==" %%a in ('wmic os get ProductType /value 2^>nul') do if not "%%a"=="" set "OS_PTYPE=%%a"
:: Strip trailing whitespace / carriage returns
set "OS_BUILD=%OS_BUILD: =%"
set "OS_PTYPE=%OS_PTYPE: =%"
:: If BOTH CIM and wmic failed, OS_BUILD is empty and the `if %OS_BUILD% GEQ ...`
:: ladder below is a cmd syntax error. Default to 0 so WIN_GEN stays 'unknown'
:: and INIT 4 blocks as unsupported (fail safe, not fail open).
if not defined OS_BUILD set "OS_BUILD=0"

:: IE version - try svcVersion first, then Version key
for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Internet Explorer" /v svcVersion 2^>nul') do set "IE_VER=%%a"
if "%IE_VER%"=="unknown" (
    for /f "tokens=3" %%a in ('reg query "HKLM\SOFTWARE\Microsoft\Internet Explorer" /v Version 2^>nul') do set "IE_VER=%%a"
)

:: Classify Windows generation for conditional command selection
if %OS_BUILD% GEQ 22000                                   set "WIN_GEN=Win11"
if %OS_BUILD% GEQ 10240 if %OS_BUILD% LSS 22000           set "WIN_GEN=Win10"
if %OS_BUILD% GEQ 9600  if %OS_BUILD% LSS 10240           set "WIN_GEN=Win8.1"
if %OS_BUILD% GEQ 9200  if %OS_BUILD% LSS 9600            set "WIN_GEN=Win8"
if %OS_BUILD% GEQ 7600  if %OS_BUILD% LSS 9200            set "WIN_GEN=Win7"

(echo Windows Generation : %WIN_GEN%)>> "%REPORT%"
(echo Windows Build      : %OS_BUILD%)>> "%REPORT%"
(echo Windows Version    : %OS_VER%)>> "%REPORT%"
echo Product Type       : %OS_PTYPE%  (1=Client/Workstation  2=DomainController  3=Server)>> "%REPORT%"
echo IE Version         : %IE_VER%  (legacy ref only - Edge is primary browser on Win10/11)>> "%REPORT%"
echo.>> "%REPORT%"
echo %C_GREEN%[INIT 3/14]%C_RESET% %WIN_GEN% Build %OS_BUILD%  IE %IE_VER%  ProductType %OS_PTYPE%

:: ====================================================================
:: [INIT 4/14] UNSUPPORTED OS CHECK (Exit code 3)
:: ====================================================================
echo %C_GREEN%[INIT 4/14]%C_RESET% Checking OS compatibility...
echo --- [INIT 4/14] OS Compatibility Check --->> "%REPORT%"
set "OS_BLOCK_REASON="

if "%OS_PTYPE%"=="2" set "OS_BLOCK_REASON=Domain Controller (ProductType 2)"
if "%OS_PTYPE%"=="3" set "OS_BLOCK_REASON=Server OS (ProductType 3) - many checks behave differently on Server"
if "%WIN_GEN%"=="Win7"  set "OS_BLOCK_REASON=Windows 7 (EOL - missing commands used by this script)"
if "%WIN_GEN%"=="Win8"  set "OS_BLOCK_REASON=Windows 8 (EOL)"
if "%WIN_GEN%"=="unknown" set "OS_BLOCK_REASON=Unrecognised Windows version (Build %OS_BUILD%)"

if "%OS_BLOCK_REASON%"=="" goto :os_check_passed

echo  [UNSUPPORTED] %OS_BLOCK_REASON%>> "%REPORT%"
if "%DEV_MODE%"=="1" (
    rem Use delayed expansion: OS_BLOCK_REASON can contain ( ) (e.g. "Server OS
    rem (ProductType 3)"). %var% expands at block-parse time, so a ) in the
    rem value would close this if-block early ("- was unexpected at this time"
    rem on Server editions). !var! expands at run time and stays inside echo.
    echo  [WARNING] Unsupported OS: !OS_BLOCK_REASON!>> "%REPORT%"
    echo  [WARNING] -dev override active. Continuing on unsupported OS.>> "%REPORT%"
    echo  [WARNING] Some checks may fail or return incorrect results.>> "%REPORT%"
    echo %C_GREEN%[INIT 4/14]%C_RESET% WARN: !OS_BLOCK_REASON! -- -dev override active, continuing.
    call :dz_finding WARNING INIT OSCOMPAT "Unsupported OS - -dev override active; results may be unreliable"
    goto :os_check_passed
)
echo.
echo  %C_RED%[EXIT 3]%C_RESET% Unsupported OS detected: %OS_BLOCK_REASON%
echo  This script targets Windows 10 and Windows 11 client editions.
echo  Use the -dev switch to run anyway on unsupported versions.
echo  Example:  WIN11_SecurityAudit.bat -dev
echo.
echo  [BLOCKED] Use -dev to override. Exiting.>> "%REPORT%"
set "EXIT_CODE=3"
goto :end_script
:os_check_passed
(echo  [OK] OS supported: %WIN_GEN% Build %OS_BUILD%)>> "%REPORT%"
echo %C_GREEN%[INIT 4/14]%C_RESET% OS check: OK (%WIN_GEN%)
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 5/14] SAFE MODE DETECTION
:: ====================================================================
echo %C_GREEN%[INIT 5/14]%C_RESET% Detecting boot mode...
echo --- [INIT 5/14] Safe Mode Detection --->> "%REPORT%"
echo  Command: powershell "(Get-CimInstance Win32_ComputerSystem).BootupState"  [wmic fallback]>> "%REPORT%"
:: Primary: CIM (works on 24H2+ where wmic is gone); wmic fallback for older hosts.
set "BOOTSTATE="
echo (Get-CimInstance Win32_ComputerSystem -EA SilentlyContinue).BootupState > "%PSRUN%"
for /f "usebackq delims=" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%" 2^>nul`) do set "BOOTSTATE=%%a"
if not defined BOOTSTATE for /f "tokens=2 delims==" %%a in ('wmic computersystem get BootupState /value 2^>nul') do set "BOOTSTATE=%%a"
:: CIM and wmic both silent used to read as "[OK] Normal mode boot." Windows
:: sets SAFEBOOT_OPTION in every Safe Mode boot, so that is the second source;
:: with neither, the report says the boot mode was not read.
set "_BOOTUNREAD="
if not defined BOOTSTATE if defined SAFEBOOT_OPTION set "BOOTSTATE=Safe mode, SAFEBOOT_OPTION=%SAFEBOOT_OPTION%"
if not defined BOOTSTATE set "_BOOTUNREAD=1"
echo %BOOTSTATE%| findstr /i "safe" >nul 2>&1
if %errorlevel% equ 0 (
    set "SAFE_MODE=1"
    echo  [INFO] Running in Safe Mode.>> "%REPORT%"
    echo  System Restore Point creation not supported in Safe Mode.>> "%REPORT%"
    echo  This is a known Windows 10 bug with no workaround. Use normal mode for SRP.>> "%REPORT%"
    echo %C_GREEN%[INIT 5/14]%C_RESET% Safe Mode: YES - SRP skipped due to Win10 bug
) else (
    if defined _BOOTUNREAD echo  [INFO] Boot mode NOT read: Windows gave no BootupState through CIM or wmic. SAFEBOOT_OPTION, which Windows sets in Safe Mode, is not set, so this is taken as a normal boot.>> "%REPORT%"
    if not defined _BOOTUNREAD echo  [OK] Normal mode boot.>> "%REPORT%"
    echo %C_GREEN%[INIT 5/14]%C_RESET% Safe Mode: No - normal boot
)
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 6/14] LOG DIRECTORY CREATION
:: ====================================================================
echo --- [INIT 6/14] Log Directories --->> "%REPORT%"
echo  Report    : %REPORT%>> "%REPORT%"
echo  HTML Report: %REPORT_HTML%>> "%REPORT%"
echo  SMART data: %OUTDIR%\SmartData>> "%REPORT%"
echo  Event logs: %OUTDIR%\EventExports>> "%REPORT%"
echo  Threat IPs: %OUTDIR%\ThreatLists>> "%REPORT%"
if defined DOZE_CONSOLE_LOG (
    echo  Console log: %DOZE_CONSOLE_LOG%>> "%REPORT%"
) else (
    echo  Console log: ^(disabled via -noConsoleLog^)>> "%REPORT%"
)
echo.>> "%REPORT%"
echo %C_GREEN%[INIT 6/14]%C_RESET% Log dirs: %OUTDIR%

:: ====================================================================
:: [INIT 7/14] DETECT RESUME FROM PREVIOUS RUN
:: ====================================================================
echo %C_GREEN%[INIT 7/14]%C_RESET% Checking for previous interrupted run...
echo --- [INIT 7/14] Resume Detection --->> "%REPORT%"
if "%RESUME_MODE%"=="1" (
    echo  [RESUME] Resuming interrupted run. Pre-flight steps 8-14 skipped.>> "%REPORT%"
    echo  SRP, update checks, F8, SMART were completed in the previous run.>> "%REPORT%"
    echo.>> "%REPORT%"
    echo %C_GREEN%[INIT 7/14]%C_RESET% RESUME mode active - jumping to audit sections.
    goto :preflight_complete
)
echo  [OK] Fresh run detected. No interrupted session found.>> "%REPORT%"
echo.>> "%REPORT%"
echo %C_GREEN%[INIT 7/14]%C_RESET% Fresh run. Proceeding with full pre-flight.

:: ====================================================================
:: [INIT 8/14] CREATE RUNONCE RESUME ENTRY
:: ====================================================================
echo %C_GREEN%[INIT 8/14]%C_RESET% Creating RunOnce resume entry...
echo --- [INIT 8/14] RunOnce Resume Key --->> "%REPORT%"
echo  Command: reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" /t REG_SZ /d "\"!SCRIPT_PATH!\" -resume" /f>> "%REPORT%"
echo  If this run is interrupted (reboot/crash), Windows will automatically>> "%REPORT%"
echo  re-run the script with the -resume switch on next login.>> "%REPORT%"
echo  Key: HKCU\...\RunOnce  Value: *%SCRIPT_NAME%_resume>> "%REPORT%"
echo  The * prefix forces execution even in Safe Mode.>> "%REPORT%"

if "%READONLY_MODE%"=="1" (
    echo  [SKIP] read-only mode: RunOnce resume key not created -- a reboot mid-run will not auto-resume.>> "%REPORT%"
    echo %C_GREEN%[INIT 8/14]%C_RESET% Read-only mode - RunOnce key not created.
    goto :runonce_done
)
:: The path is expanded late (delayed expansion, not a percent variable):
:: the escaped quotes around it leave it outside cmd's own quotes, where an
:: ampersand or a caret in a folder name would end or change the command and
:: store a truncated value (found by the Run-key review, 2026-12-12).
reg add "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" /t REG_SZ /d "\"!SCRIPT_PATH!\" -resume" /f >nul 2>&1
if %errorlevel% equ 0 (
    echo  [OK] RunOnce key created successfully.>> "%REPORT%"
    set "RUNONCE_CREATED=1"
    echo %C_GREEN%[INIT 8/14]%C_RESET% RunOnce key created - removed when the audit ends.
    echo [TEMPORARY] RunOnce resume key created.>> "%CHANGELOG%"
    echo             Key: HKCU\...\RunOnce\*%SCRIPT_NAME%_resume>> "%CHANGELOG%"
    echo             Status: removed when the audit ends, whatever its exit code. It survives only a run that never reached its exit handler.>> "%CHANGELOG%"
    echo             Manual undo if needed: reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" /f>> "%CHANGELOG%"
    echo.>> "%CHANGELOG%"
) else (
    echo  [WARNING] Could not create RunOnce key. Resume will not be available.>> "%REPORT%"
    echo %C_GREEN%[INIT 8/14]%C_RESET% RunOnce key creation failed - non-fatal.
)
:runonce_done
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 9/14] NETWORK CONNECTIVITY CHECK
:: ====================================================================
echo %C_GREEN%[INIT 9/14]%C_RESET% Checking network connectivity...
echo --- [INIT 9/14] Network Connectivity --->> "%REPORT%"
echo  Command: ping -n 1 -w 2000 8.8.8.8>> "%REPORT%"

if "%READONLY_MODE%"=="1" (
    echo  [SKIP] read-only mode: no outbound connections -- network check not performed; update checks are skipped.>> "%REPORT%"
    echo %C_GREEN%[INIT 9/14]%C_RESET% Read-only mode - no network activity.
    goto :netcheck_done
)
ping -n 1 -w 2000 8.8.8.8 >nul 2>&1
if %errorlevel% equ 0 (
    set "NETWORK_AVAIL=1"
    echo  [OK] Network connected - Google DNS reachable.>> "%REPORT%"
    echo %C_GREEN%[INIT 9/14]%C_RESET% Network: Connected
    goto :netcheck_done
)
ping -n 1 -w 2000 1.1.1.1 >nul 2>&1
if %errorlevel% equ 0 (
    set "NETWORK_AVAIL=1"
    echo  [OK] Network connected - Cloudflare DNS reachable.>> "%REPORT%"
    echo %C_GREEN%[INIT 9/14]%C_RESET% Network: Connected via fallback ping
    goto :netcheck_done
)
echo  [INFO] No network detected. Update and threat list checks will be skipped.>> "%REPORT%"
echo %C_GREEN%[INIT 9/14]%C_RESET% Network: Not available. Skipping update checks.
:netcheck_done
echo.>> "%REPORT%"

:: ====================================================================
:: VT SELF-INTEGRITY CHECK
:: Runs when network is up AND ~/.vt_token exists AND -noVtSelf was
:: not passed. Hashes the script-critical binaries (PWSH host, wmic,
:: wevtutil, reg) and queries VirusTotal. Aborts the audit with
:: EXIT_CODE=7 if any are flagged malicious -- a tampered system
:: binary would invalidate every downstream finding.
:: ====================================================================
if "%NETWORK_AVAIL%"=="1" if "%VT_SELF_SKIP%"=="0" if exist "%USERPROFILE%\.vt_token" (
    echo %C_GREEN%[INIT 9/14]%C_RESET% VT integrity check on critical binaries ^(~50s^)...
    echo --- [INIT 9/14] VT Pre-flight Integrity Check --->> "%REPORT%"
    echo  Command: powershell -File tools\vt_self_check.ps1>> "%REPORT%"
    if exist "%SCRIPT_DIR%tools\vt_self_check.ps1" (
        "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\vt_self_check.ps1" -Binaries "%PWSH%","%SystemRoot%\System32\wbem\wmic.exe","%SystemRoot%\System32\wevtutil.exe","%SystemRoot%\System32\reg.exe" >> "%REPORT%" 2>&1
        set "_VTSELF_RC=!errorlevel!"
        rem PS script exit codes: 0=clean, 1=MALICIOUS (HARD FAIL), 2=NOT performed
        rem in full. 2 was read as a skip, and the tool printed its all-clear
        rem when every lookup failed; it is a raised gap now, row below.
        rem Use delayed expansion since we are inside a parenthesized block;
        rem percent-errorlevel-percent would expand at block-parse time, not runtime.
        if !errorlevel! equ 1 (
            echo  [CRITICAL] Pre-flight VT integrity check FAILED -- script-critical binary flagged.>> "%REPORT%"
            echo  [CRITICAL] Aborting audit. See report for details.>> "%REPORT%"
            rem The abort must be RECORDED, not just printed. Without this the
            rem run ends with FINDINGS COUNTED = 0 and an empty ledger while a
            rem script-critical binary is flagged as malicious -- the report
            rem would read as though nothing was found. Raised BEFORE the
            rem exit code is set, because :dz_finding would otherwise promote
            rem it to 8 and lose the specific meaning of 7.
            call :dz_finding CRITICAL INIT VTSELF "Pre-flight VirusTotal check flagged a script-critical binary - audit aborted"
            echo %C_RED%[CRITICAL]%C_RESET% Script-critical binary flagged by VirusTotal. Audit aborted.
            echo %C_RED%[CRITICAL]%C_RESET% See %REPORT% for the offending hash and engine count.
            rem The abort jumps straight to :final_exit, bypassing :end_script, so
            rem the report used to end with two [CRITICAL] lines and nothing else:
            rem no COVERAGE ^& CONFIDENCE block, no EXIT CODE / FINDINGS COUNTED
            rem footer, and no statement of how little of the audit ran. A reader
            rem could not tell whether the remaining sections were clean or never
            rem executed. Say which it was.
            echo.>> "%REPORT%"
            echo ====================================================================>> "%REPORT%"
            echo   AUDIT ABORTED AT PRE-FLIGHT -- ALMOST NOTHING WAS CHECKED>> "%REPORT%"
            echo   ------------------------------------------------------------------>> "%REPORT%"
            echo   A binary this script itself depends on was flagged by VirusTotal,>> "%REPORT%"
            echo   so the audit stopped before running ANY of its 18 sections.>> "%REPORT%"
            echo   Nothing else on this machine was examined. This is NOT a clean>> "%REPORT%"
            echo   result and NOT a statement about the rest of the system -- it is>> "%REPORT%"
            echo   the audit refusing to trust its own tools.>> "%REPORT%"
            echo.>> "%REPORT%"
            echo   Next: verify the flagged hash yourself, since a single-engine hit>> "%REPORT%"
            echo   is often a false positive. If it is real, treat this machine as>> "%REPORT%"
            echo   compromised and follow the guidance in READ THIS FIRST above.>> "%REPORT%"
            echo.>> "%REPORT%"
            echo   EXIT CODE: 7    FINDINGS COUNTED: !FINDINGS!>> "%REPORT%"
            echo ====================================================================>> "%REPORT%"
            rem This abort comes after INIT 8 created the RunOnce resume entry and
            rem jumps past :end_script, which is where that entry is removed. Remove
            rem it here too, or the next logon relaunches the audit with -resume.
            reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" /f >nul 2>&1
            set "EXIT_CODE=7"
            goto :final_exit
        )
        if "!_VTSELF_RC!"=="2" call :dz_finding WARNING INIT VTSELF "Pre-flight VirusTotal integrity check NOT performed in full - a script-critical binary could not be verified"
        if not "!_VTSELF_RC!"=="0" if not "!_VTSELF_RC!"=="1" if not "!_VTSELF_RC!"=="2" (
            echo  [WARNING] Pre-flight VT integrity check NOT performed -- vt_self_check.ps1 exited !_VTSELF_RC!, which is no verdict.>> "%REPORT%"
            call :dz_finding WARNING INIT VTSELF "Pre-flight VirusTotal integrity check produced no verdict - NOT performed"
        )
    ) else (
        echo  [WARNING] Pre-flight VT integrity check NOT performed -- vt_self_check.ps1 not found at "%SCRIPT_DIR%tools\vt_self_check.ps1">> "%REPORT%"
        call :dz_finding WARNING INIT VTSELF "Pre-flight VirusTotal integrity check NOT performed - tools\vt_self_check.ps1 missing"
        echo  [INFO] To enable it, ensure the>> "%REPORT%"
        echo         tools folder ships alongside doze_sec.bat ^(both must live in>> "%REPORT%"
        echo         the same directory^), then re-run.>> "%REPORT%"
    )
    echo.>> "%REPORT%"
)

:: ====================================================================
:: [INIT 10/14] SELF-UPDATE CHECK
:: ====================================================================
echo %C_GREEN%[INIT 10/14]%C_RESET% Checking for script updates...
echo --- [INIT 10/14] Self-Update Check --->> "%REPORT%"
echo  Command: Invoke-WebRequest %UPDATE_URL%/version.txt ^&^& powershell -File tools\threat_list_sync.ps1 -BaseUrl ^<URL^> -LocalDir ^<dir^> -StaleDays 60>> "%REPORT%"

if "%READONLY_MODE%"=="1" (
    echo  [SKIP] read-only mode: self-update check and threat-list sync not performed -- no network connections.>> "%REPORT%"
    echo %C_GREEN%[INIT 10/14]%C_RESET% Read-only mode - update checks skipped.
    goto :update_done
)
if "%NETWORK_AVAIL%"=="0" (
    echo  [SKIP] No network available.>> "%REPORT%"
    echo %C_GREEN%[INIT 10/14]%C_RESET% Skipped - no network available.
    goto :update_done
)

:: Detect unconfigured placeholder URL and skip silently
echo %UPDATE_URL% | findstr /c:"YOURUSERNAME" >nul 2>&1
if %errorlevel% equ 0 (
    echo  [SKIP] UPDATE_URL not configured. Set it at the top of this script.>> "%REPORT%"
    echo %C_GREEN%[INIT 10/14]%C_RESET% Update URL not configured - set UPDATE_URL at top of script.
    goto :update_done
)

echo  Fetching remote version from: %UPDATE_URL%/version.txt>> "%REPORT%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\self_update_check.ps1" -LocalVer "%SCRIPT_VERSION%" -RemoteUrl "%UPDATE_URL%/version.txt" -DownloadUrl "%UPDATE_URL%/%SCRIPT_NAME%.bat">> "%REPORT%" 2>&1
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\self_update_check.ps1" -LocalVer "%SCRIPT_VERSION%" -RemoteUrl "%UPDATE_URL%/version.txt" -DownloadUrl "%UPDATE_URL%/%SCRIPT_NAME%.bat"

:: Threat intel list update (use -sdu to skip)
if "%SKIP_THREAT_UPDATE%"=="1" (
    echo  [SKIP] Threat list update skipped via -sdu switch.>> "%REPORT%"
    goto :update_done
)
echo  Checking for updated threat indicator lists...>> "%REPORT%"
echo  Mode: INCREMENTAL (new entries merged, existing preserved)>> "%REPORT%"
:: -LocalDir points at the RUNTIME ThreatLists (not the repo) so freshness
:: headers and upstream-fetched line additions land in C:\SecurityAudit\
:: ThreatLists -- keeping the repo's ThreatLists/ clean across audit runs.
:: (closes #106)
if exist "%SCRIPT_DIR%tools\threat_list_sync.ps1" (
    rem inside parens use rem, not :: -- :: comments containing ) close the
    rem block prematurely (CMD parses :: as a label, not a comment, inside
    rem parenthesized scopes). closes #108
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\threat_list_sync.ps1" -BaseUrl "%UPDATE_URL%/ThreatLists" -LocalDir "%OUTDIR%\ThreatLists" -StaleDays 60>> "%REPORT%" 2>&1
) else (
    echo  [INFO] tools\threat_list_sync.ps1 not found -- threat list update skipped.>> "%REPORT%"
)
:update_done
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 11/14] ENABLE F8 SAFE MODE SELECTION
:: ====================================================================
echo %C_GREEN%[INIT 11/14]%C_RESET% Re-enabling F8 Safe Mode selection...
echo --- [INIT 11/14] F8 Boot Menu --->> "%REPORT%"
echo  Command: bcdedit /enum {bootmgr}>> "%REPORT%"
echo  Re-enables the F8 key during boot for Safe Mode access.>> "%REPORT%"
echo  Enabled by default on Win7 and Server 2012/2012 R2.>> "%REPORT%"
echo  Disabled by default on Windows 8 and later (by design for fast boot).>> "%REPORT%"

if "%WIN_GEN%"=="Win7" (
    echo  [SKIP] Win7 - F8 is already enabled by default.>> "%REPORT%"
    echo %C_GREEN%[INIT 11/14]%C_RESET% Skipped - Win7 F8 already enabled by default.
    goto :f8_done
)

:: Capture current bcdedit state BEFORE making any changes
set "PREV_BOOTMENU=absent"
set "PREV_TIMEOUT=absent"
bcdedit /enum {bootmgr} 2>nul > "%TEMP%\bcd_snap_%TIMESTAMP%.txt"
if exist "%TEMP%\bcd_snap_%TIMESTAMP%.txt" (
    for /f "tokens=2" %%a in ('findstr /i "displaybootmenu" "%TEMP%\bcd_snap_%TIMESTAMP%.txt"') do set "PREV_BOOTMENU=%%a"
    for /f "tokens=2" %%a in ('findstr /i "^timeout" "%TEMP%\bcd_snap_%TIMESTAMP%.txt"') do set "PREV_TIMEOUT=%%a"
    del "%TEMP%\bcd_snap_%TIMESTAMP%.txt" >nul 2>&1
)

if "%READONLY_MODE%"=="1" (
    echo  [SKIP] read-only mode: boot menu left as found ^(displaybootmenu=%PREV_BOOTMENU%, timeout=%PREV_TIMEOUT%^) -- nothing written with bcdedit.>> "%REPORT%"
    echo %C_GREEN%[INIT 11/14]%C_RESET% Read-only mode - boot configuration untouched.
    goto :f8_done
)

rem Apply ONLY the settings that are not already at the desired value, so the
rem changelog and undo script record real modifications -- not phantom
rem "[CHANGED]" entries on machines where the boot menu is already enabled.
set "BOOTMENU_CHANGED=0"
set "TIMEOUT_CHANGED=0"

if /i not "%PREV_BOOTMENU%"=="yes" (
    bcdedit /set {bootmgr} displaybootmenu yes >nul 2>&1
    if !errorlevel! equ 0 (
        set "BOOTMENU_CHANGED=1"
    ) else (
        echo  [WARNING] Could not set displaybootmenu. bcdedit may be restricted.>> "%REPORT%"
        echo %C_GREEN%[INIT 11/14]%C_RESET% displaybootmenu set returned non-zero - non-fatal.
    )
)

if not "%PREV_TIMEOUT%"=="5" (
    bcdedit /timeout 5 >nul 2>&1
    if !errorlevel! equ 0 (
        set "TIMEOUT_CHANGED=1"
    ) else (
        echo  [WARNING] Could not set boot timeout. bcdedit may be restricted.>> "%REPORT%"
    )
)

if "!BOOTMENU_CHANGED!"=="1" (
    echo  [CHANGED] displaybootmenu: was %PREV_BOOTMENU% -- set to yes>> "%REPORT%"
    echo [CHANGED] bcdedit {bootmgr} displaybootmenu: was "%PREV_BOOTMENU%" -- set to "yes">> "%CHANGELOG%"
)
if "!TIMEOUT_CHANGED!"=="1" (
    echo  [CHANGED] timeout: was %PREV_TIMEOUT% -- set to 5>> "%REPORT%"
    echo [CHANGED] bcdedit {bootmgr} timeout: was "%PREV_TIMEOUT%" -- set to "5">> "%CHANGELOG%"
)

if "!BOOTMENU_CHANGED!"=="0" if "!TIMEOUT_CHANGED!"=="0" (
    echo  [OK] Boot menu already enabled ^(displaybootmenu=yes, timeout=5^) -- no change made.>> "%REPORT%"
    echo %C_GREEN%[INIT 11/14]%C_RESET% F8 boot menu already enabled - no change needed.
    goto :f8_done
)

rem At least one real change -- finalize the changelog, undo script, and flag.
echo.>> "%CHANGELOG%"
set "SCRIPT_CHANGED=1"
echo echo Restoring boot menu settings...>> "%UNDO_BAT%"
if "!BOOTMENU_CHANGED!"=="1" if "%PREV_BOOTMENU%"=="absent" echo bcdedit /deletevalue {bootmgr} displaybootmenu>> "%UNDO_BAT%"
if "!BOOTMENU_CHANGED!"=="1" if not "%PREV_BOOTMENU%"=="absent" echo bcdedit /set {bootmgr} displaybootmenu %PREV_BOOTMENU%>> "%UNDO_BAT%"
if "!TIMEOUT_CHANGED!"=="1" if "%PREV_TIMEOUT%"=="absent" echo bcdedit /deletevalue {bootmgr} timeout>> "%UNDO_BAT%"
if "!TIMEOUT_CHANGED!"=="1" if not "%PREV_TIMEOUT%"=="absent" (echo bcdedit /timeout %PREV_TIMEOUT%)>> "%UNDO_BAT%"
echo echo Boot menu settings restored.>> "%UNDO_BAT%"
echo.>> "%UNDO_BAT%"
echo %C_GREEN%[INIT 11/14]%C_RESET% F8 boot menu re-enabled - only changed settings logged.
:f8_done
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 12/14] SYSTEM RESTORE POINT
:: ====================================================================
echo %C_GREEN%[INIT 12/14]%C_RESET% Creating System Restore Point...
echo --- [INIT 12/14] System Restore Point --->> "%REPORT%"
(echo  Description: Pre-WIN11-Security-Audit-v%SCRIPT_VERSION%)>> "%REPORT%"
echo  Note: Vista and later ONLY. Client OS ONLY. Not supported on Server.>> "%REPORT%"
echo  Known Win10 bug: SRP creation FAILS in Safe Mode with no workaround.>> "%REPORT%"
echo  If you require a restore point, always run this script in Normal mode.>> "%REPORT%"

if "%READONLY_MODE%"=="1" (
    echo  [SKIP] read-only mode: no restore point created; System Protection left as found.>> "%REPORT%"
    echo %C_GREEN%[INIT 12/14]%C_RESET% Read-only mode - restore point skipped.
    goto :srp_done
)
if "%SKIP_SRP%"=="1" (
    echo  [SKIP] -nosrp switch active.>> "%REPORT%"
    echo %C_GREEN%[INIT 12/14]%C_RESET% SRP skipped via -nosrp switch.
    goto :srp_done
)
if "%SAFE_MODE%"=="1" (
    echo  [SKIP] In Safe Mode - SRP not possible. Win10 known bug with no workaround.>> "%REPORT%"
    echo %C_GREEN%[INIT 12/14]%C_RESET% SRP skipped - Safe Mode Windows 10 known bug.
    goto :srp_done
)
if "%OS_PTYPE%" NEQ "1" (
    echo  [SKIP] Server or Domain Controller OS - SRP not supported.>> "%REPORT%"
    echo %C_GREEN%[INIT 12/14]%C_RESET% SRP skipped - Server or DC OS not supported.
    goto :srp_done
)
if "%WIN_GEN%"=="Win7" (
    echo  [SKIP] Skipped on Win7 - use built-in System Restore manually.>> "%REPORT%"
    echo %C_GREEN%[INIT 12/14]%C_RESET% SRP skipped - Win7, use built-in System Restore manually.
    goto :srp_done
)

echo  Creating... (can take 30-60 seconds)
del "%TEMP%\dz_srp_created.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\srp_check.ps1" -Description "Pre-WIN11-Security-Audit-v%SCRIPT_VERSION%" -MarkerFile "%TEMP%\dz_srp_created.txt">> "%REPORT%" 2>&1

rem Log the restore point to the changelog ONLY if one was actually created.
rem srp_check.ps1 writes the marker only when Get-ComputerRestorePoint's max
rem SequenceNumber actually increased -- Windows throttles restore points to
rem one per 24h, so on a re-run the marker (and therefore the [CREATED] log
rem entry) is correctly absent.
if exist "%TEMP%\dz_srp_created.txt" (
    echo [CREATED] System Restore Point: "Pre-WIN11-Security-Audit-v%SCRIPT_VERSION%">> "%CHANGELOG%"
    echo           This is a safety net -- it lets you roll back any changes made AFTER this point.>> "%CHANGELOG%"
    echo           Undo ^(if desired^): Control Panel ^> System ^> System Protection ^> System Restore>> "%CHANGELOG%"
    echo           Select the restore point named Pre-WIN11-Security-Audit-v%SCRIPT_VERSION%>> "%CHANGELOG%"
    echo           NOTE: This is intentional and recommended. Only remove it if you are certain.>> "%CHANGELOG%"
    echo.>> "%CHANGELOG%"
    set "SCRIPT_CHANGED=1"
    del "%TEMP%\dz_srp_created.txt" 2>nul
)
:srp_done
echo.>> "%REPORT%"

:: ====================================================================
:: [INIT 13/14] DISK CONFIGURATION AND FREE SPACE
:: ====================================================================
echo %C_GREEN%[INIT 13/14]%C_RESET% Checking disk configuration and available space...
echo --- [INIT 13/14] Disk Configuration --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_ComputerSystem -EA SilentlyContinue">> "%REPORT%"
echo  Determines: SSD/HDD/VM/error. Sets SKIP_DEFRAG flag accordingly.>> "%REPORT%"
echo  SKIP_DEFRAG values: no=HDD, yes_ssd=SSD, yes_vm=VirtualDisk, yes_error=SmartCTL error>> "%REPORT%"

:: VM detection (report) -- extracted to tools\disk_info.ps1 (no cmd escaping)
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\disk_info.ps1" -Mode VmReport>> "%REPORT%" 2>&1

:: Get a single word output to set SKIP_DEFRAG variable in cmd
for /f "usebackq" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\disk_info.ps1" -Mode VmFlag 2^>nul`) do set "VM_CHECK=%%a"
if /i "%VM_CHECK%"=="yes_vm" set "SKIP_DEFRAG=yes_vm"

:: SSD detection
for /f "usebackq" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\disk_info.ps1" -Mode SsdFlag 2^>nul`) do set "SSD_CHECK=%%a"
if /i "%SSD_CHECK%"=="yes_ssd" set "SKIP_DEFRAG=yes_ssd"

echo.>> "%REPORT%"
echo Disk type flag: SKIP_DEFRAG=%SKIP_DEFRAG%>> "%REPORT%"
echo  no=HDD (defrag OK)  yes_ssd=SSD (skip defrag)  yes_vm=VM (skip defrag)>> "%REPORT%"

:: Disk detail report
echo.>> "%REPORT%"
echo --- Physical Disk Details --->> "%REPORT%"
echo  Command: powershell -Command "Get-PhysicalDisk -EA SilentlyContinue">> "%REPORT%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\disk_info.ps1" -Mode DiskDetail>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Free Space on System Drive Before Audit --->> "%REPORT%"
echo  Command: tools\disk_info.ps1 -Mode FreeSpace -SystemDrive %SystemDrive%   [wmic logicaldisk fallback]>> "%REPORT%"
:: Primary: PowerShell Get-CimInstance via tools\disk_info.ps1 (works on all Win10/11 incl. 24H2+)
for /f "usebackq" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\disk_info.ps1" -Mode FreeSpace -SystemDrive "%SystemDrive%" 2^>nul`) do (
    if not "%%a"=="" if not "%%a"=="0" set "FREE_BEFORE=%%a"
)
:: Fallback: wmic (for older systems where CIM may not be available)
if not "%FREE_BEFORE%"=="0" goto :freebefore_done
for /f "tokens=2 delims==" %%a in ('wmic logicaldisk where "DeviceID=^'%SystemDrive%^'" get FreeSpace /value 2^>nul') do (
    if not "%%a"=="" set "FREE_BEFORE=%%a"
)
set "FREE_BEFORE=%FREE_BEFORE: =%"
:freebefore_done
echo System drive: %SystemDrive%>> "%REPORT%"
echo Free space  : %FREE_BEFORE% bytes>> "%REPORT%"
echo.>> "%REPORT%"
echo %C_GREEN%[INIT 13/14]%C_RESET% Disk: SKIP_DEFRAG=%SKIP_DEFRAG%  Free: %FREE_BEFORE% bytes

:: ====================================================================
:: [INIT 14/14] SMART DISK HEALTH CHECK
:: ====================================================================
echo %C_GREEN%[INIT 14/14]%C_RESET% Running SMART disk health check...
echo ====================================================================>> "%REPORT%"
echo  [INIT 14/14] SMART DISK HEALTH CHECK>> "%REPORT%"
echo  Alert statuses: Error, Degraded, Unknown, PredFail, Service,>> "%REPORT%"
echo                  Stressed, NonRecover, Unhealthy, Warning, FAILED>> "%REPORT%"
echo  smartctl (smartmontools) used if installed; WMI used as fallback.>> "%REPORT%"
echo  Install smartmontools for richer SMART attribute data:>> "%REPORT%"
echo    https://www.smartmontools.org/wiki/Download>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

:: Locate smartctl.exe
if exist "%ProgramFiles%\smartmontools\bin\smartctl.exe"       set "SMARTCTL_PATH=%ProgramFiles%\smartmontools\bin\smartctl.exe"
if exist "%ProgramFiles(x86)%\smartmontools\bin\smartctl.exe"  set "SMARTCTL_PATH=%ProgramFiles(x86)%\smartmontools\bin\smartctl.exe"
if exist "%SCRIPT_DIR%smartctl.exe"                            set "SMARTCTL_PATH=%SCRIPT_DIR%smartctl.exe"
where smartctl.exe >nul 2>&1
if %errorlevel% equ 0 (
    for /f %%p in ('where smartctl.exe 2^>nul') do set "SMARTCTL_PATH=%%p"
)

:: Dispatch to native or WMI path via call -- avoids a "goto :smart_wmi_fallback"
:: pattern that crashed on some Windows builds with "system cannot find the batch
:: label specified". The if/else body holds only `call :label` (single token, no
:: bare parens) so it parses cleanly; the subroutines stay at top-level scope so
:: their existing heredocs with bare parens like `($disk in $d)` remain valid.
if "%SMARTCTL_PATH%"=="" (
    call :_smart_wmi_run
) else (
    call :_smart_native_run
)
goto :smart_done

:_smart_native_run
echo --- smartctl SMART Report --->> "%REPORT%"
echo  Command: "%SMARTCTL_PATH%" --scan>> "%REPORT%"
echo Using: %SMARTCTL_PATH%>> "%REPORT%"
"%SMARTCTL_PATH%" --scan 2>nul>> "%REPORT%"
echo.>> "%REPORT%"

:: Run on each physical drive 0-7; smartctl exits non-zero if drive bad
for /l %%n in (0,1,7) do (
    "%SMARTCTL_PATH%" -i -H "\\.\PhysicalDrive%%n" > "%OUTDIR%\SmartData\Drive%%n_%TIMESTAMP%.txt" 2>nul
    if exist "%OUTDIR%\SmartData\Drive%%n_%TIMESTAMP%.txt" (
        echo --- PhysicalDrive%%n --->> "%REPORT%"
        echo  Command: type "%OUTDIR%\SmartData\Drive%%n_%TIMESTAMP%.txt">> "%REPORT%"
        type "%OUTDIR%\SmartData\Drive%%n_%TIMESTAMP%.txt">> "%REPORT%"
        type "%OUTDIR%\SmartData\Drive%%n_%TIMESTAMP%.txt" 2>nul | findstr /i /c:"FAILED" /c:"Error" /c:"Degraded" /c:"PredFail" >nul 2>&1
        if !errorlevel! equ 0 (
            echo [WARNING] SMART failure status on PhysicalDrive%%n - BACK UP DATA NOW>> "%REPORT%"
            set "SMART_WARN=1"
        )
    )
)
goto :eof

:_smart_wmi_run
echo --- WMI Disk Health (smartctl not found - WMI fallback) --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_DiskDrive -EA SilentlyContinue">> "%REPORT%"
echo For full SMART attribute data install smartmontools.>> "%REPORT%"
echo.>> "%REPORT%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\smart_health.ps1" -Mode Report>> "%REPORT%" 2>&1

:: The health state is read through a file and set /p, never a for /f
:: backtick: a query that did not answer used to leave SMART_WARN at 0 and
:: read "All drives healthy". gap (or no state at all) is SMART_GAP.
set "WMI_HEALTH="
del "%TEMP%\dz_smart_state.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\smart_health.ps1" -Mode State -StateFile "%TEMP%\dz_smart_state.txt" 2>nul
if exist "%TEMP%\dz_smart_state.txt" set /p WMI_HEALTH=<"%TEMP%\dz_smart_state.txt"
del "%TEMP%\dz_smart_state.txt" 2>nul
if /i "%WMI_HEALTH%"=="warn" set "SMART_WARN=1"
if /i not "%WMI_HEALTH%"=="warn" if /i not "%WMI_HEALTH%"=="ok" set "SMART_GAP=1"
goto :eof

:smart_done
if "%SMART_WARN%"=="1" (
    echo.>> "%REPORT%"
    echo [WARNING] One or more drives report SMART/health failure. Back up data immediately.>> "%REPORT%"
    echo [WARNING] Do not run this script again until drives are replaced or verified.>> "%REPORT%"
    call :dz_finding WARNING INIT SMART "Drive reports SMART/health failure - back up data immediately"
    echo %C_GREEN%[INIT 14/14]%C_RESET% SMART: WARNING - drive health issue detected
) else if "%SMART_GAP%"=="1" (
    echo.>> "%REPORT%"
    echo [WARNING] Drive health check NOT performed -- Windows did not report the drives' health, so a failing drive would go unseen.>> "%REPORT%"
    call :dz_finding WARNING INIT SMART "Drive health check NOT performed - Windows did not report the drives' health"
    echo %C_GREEN%[INIT 14/14]%C_RESET% SMART: NOT checked - Windows did not report drive health
) else (
    echo.>> "%REPORT%"
    echo [OK] All drives healthy.>> "%REPORT%"
    echo %C_GREEN%[INIT 14/14]%C_RESET% SMART: All drives healthy
)
echo.>> "%REPORT%"

:: ====================================================================
:: PRE-FLIGHT COMPLETE - Begin security audit sections
:: ====================================================================
:preflight_complete
echo.>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
echo  PRE-FLIGHT COMPLETE - Starting 18-Section Security Audit>> "%REPORT%"
(echo  OS       : %WIN_GEN%  Build %OS_BUILD%  ProductType %OS_PTYPE%)>> "%REPORT%"
(echo  Disk     : SKIP_DEFRAG=%SKIP_DEFRAG%  Free=%FREE_BEFORE% bytes)>> "%REPORT%"
(echo  SafeMode : %SAFE_MODE%   Network: %NETWORK_AVAIL%   Resume: %RESUME_MODE%)>> "%REPORT%"
(echo  Exit code so far: %EXIT_CODE%  [0=clean, 2=warning accumulated])>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
echo.>> "%REPORT%"

echo.
echo %C_BOLD%%C_WHITE%====================================================================
echo  Pre-flight complete. Starting 18-section security audit...%C_RESET%
echo %C_BOLD%%C_WHITE%====================================================================%C_RESET%
echo.

:: ====================================================================
echo %C_CYAN%[1/18]%C_RESET% Collecting system identity and patch level...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [1/18] SYSTEM IDENTITY AND PATCH LEVEL>> "%REPORT%"
echo  THREAT: Unpatched OS as exploit entry point (T1190)>> "%REPORT%"
echo  MDDR 2023: Forest Blizzard used CVE-2023-23397 (Outlook zero-day)>> "%REPORT%"
echo       and Mulberry Typhoon used CVE-2022-27518. Patch fast.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo  Command: powershell -File tools\system_listing.ps1 -Mode OsSummary   [CIM: Win32_OperatingSystem, Win32_ComputerSystem, Win32_QuickFixEngineering]>> "%REPORT%"
call :dz_listing OsSummary - 1 AUDITGAP "Operating-system summary"

echo.>> "%REPORT%"
echo --- Last 20 Hotfixes (newest first) --->> "%REPORT%"
echo  Command: powershell -Command "Get-HotFix">> "%REPORT%"
echo Get-HotFix ^| Sort-Object InstalledOn -Descending -EA SilentlyContinue ^| Select-Object -First 20 HotFixID,InstalledOn,Description ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Pending Reboot Check (what is queued, and whether the flag predates the last boot) --->> "%REPORT%"
echo  Command: powershell -Command "Test-Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\WindowsUpdate\Auto Update\RebootRequired'"   [also CBS\RebootPending and PendingFileRenameOperations]>> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v PendingFileRenameOperations>> "%REPORT%"
echo  Command: powershell -File tools\pending_reboot_check.ps1>> "%REPORT%"
rem The tool prints every flag that is present, the queued file operations
rem beneath the finding, and whether each flag was written before or after the
rem last boot. A flag that predates the boot survived a restart, so "reboot and
rem re-run" is not the advice; the state file's second field carries that age.
del "%TEMP%\dz_reboot.txt" 2>nul
del "%TEMP%\dz_reboot_gap.txt" 2>nul
del "%TEMP%\dz_reboot_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\pending_reboot_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\pending_reboot_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\pending_reboot_check.ps1 not found -- pending-reboot check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 1 REBOOT "Pending-reboot check NOT performed - tool missing"
)
set "REBOOT_AGE=unknown"
set "REBOOT_LINE="
if exist "%TEMP%\dz_reboot_state.txt" set /p REBOOT_LINE=<"%TEMP%\dz_reboot_state.txt"
if defined REBOOT_LINE for /f "tokens=2 delims=|" %%a in ("%REBOOT_LINE%") do set "REBOOT_AGE=%%a"
del "%TEMP%\dz_reboot_state.txt" 2>nul
if exist "%TEMP%\dz_reboot.txt" (
    set "REBOOT_SEV="
    set /p REBOOT_SEV=<"%TEMP%\dz_reboot.txt"
    if "!REBOOT_AGE!"=="stale" (
        echo [EXIT 4] A reboot is pending, but every flag predates the last boot: restarting again is unlikely to clear it.>> "%REPORT%"
        echo [EXIT 4] Review the queued operations listed above. Results may be incomplete until they are applied.>> "%REPORT%"
    ) else (
        echo [EXIT 4] A reboot is pending. Restart the system -- not Shut down -- then re-run the audit.>> "%REPORT%"
        echo [EXIT 4] Results may be incomplete until the pending reboot is applied.>> "%REPORT%"
    )
    call :dz_finding !REBOOT_SEV! 1 REBOOT "Reboot pending - audit results may be incomplete"
    if !EXIT_CODE! LSS 4 set "EXIT_CODE=4"
    del "%TEMP%\dz_reboot.txt" 2>nul
)
if exist "%TEMP%\dz_reboot_gap.txt" (
    rem A gap is its own row: the tool could not read (part of) the reboot flags.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_reboot_gap.txt"
    call :dz_finding !_GAPSEV! 1 REBOOT "Pending-reboot check NOT performed - registry unreadable"
    del "%TEMP%\dz_reboot_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Windows Update Last Run --->> "%REPORT%"
echo  Command: powershell -Command "try{$r=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $r | Select-Object LastSearchSuccessDate,LastInstallationSuccessDate | Format-List}catch{'WU COM object unavailable.'}">> "%REPORT%"
echo try{$r=(New-Object -ComObject Microsoft.Update.AutoUpdate).Results; $r ^| Select-Object LastSearchSuccessDate,LastInstallationSuccessDate ^| Format-List}catch{'WU COM object unavailable.'} > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 1/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 1
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 1/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 1/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[2/18]%C_RESET% Auditing user accounts and privileges...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [2/18] USER ACCOUNTS AND PRIVILEGE AUDIT>> "%REPORT%"
echo  THREAT: Hidden backdoor local admin accounts (T1136.001)>> "%REPORT%"
echo  MDDR 2023: Russian and Iranian actors create accounts post-compromise.>> "%REPORT%"
echo       North Korean actors use RMM tools as backup persistent access.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- All Local Users --->> "%REPORT%"
echo  Command: net user>> "%REPORT%"
echo  [INFO] Local user account inventory.>> "%REPORT%"
net user>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Detailed Account Info: LastLogon, PasswordLastSet, SID --->> "%REPORT%"
echo  Command: powershell -Command "Get-LocalUser">> "%REPORT%"
echo  [INFO] Account details for privilege audit.>> "%REPORT%"
echo Get-LocalUser ^| Select-Object Name,Enabled,LastLogon,PasswordLastSet,PasswordExpires,SID ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Local Administrators Group --->> "%REPORT%"
echo  Command: powershell -File tools\system_listing.ps1 -Mode Group -Sid S-1-5-32-544   [by SID: the group is Administratoren, Administrateurs... elsewhere]>> "%REPORT%"
call :dz_listing Group S-1-5-32-544 2 T1078.001 "Administrators group"

echo.>> "%REPORT%"
echo --- Remote Desktop Users Group --->> "%REPORT%"
echo  Command: powershell -File tools\system_listing.ps1 -Mode Group -Sid S-1-5-32-555   [by SID, in any Windows language]>> "%REPORT%"
call :dz_listing Group S-1-5-32-555 2 T1078.001 "Remote Desktop Users group"

echo.>> "%REPORT%"
echo --- Guest Account (must be Disabled) --->> "%REPORT%"
echo  Command: net user guest>> "%REPORT%"
net user guest>> "%REPORT%" 2>&1
echo  Command: powershell -File tools\guest_account_check.ps1>> "%REPORT%"
del "%TEMP%\dz_guest_hit.txt" 2>nul
del "%TEMP%\dz_guest_gap.txt" 2>nul
del "%TEMP%\dz_guest_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\guest_account_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\guest_account_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\guest_account_check.ps1 not found -- Guest-account check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 2 T1078.001 "Guest-account check NOT performed - tool missing"
)
if exist "%TEMP%\dz_guest_hit.txt" (
    call :dz_finding WARNING 2 T1078.001 "Guest account SID -501 is ENABLED"
    del "%TEMP%\dz_guest_hit.txt" 2>nul
)
if exist "%TEMP%\dz_guest_gap.txt" (
    rem A gap is its own row: the local accounts could not be read.
    call :dz_finding WARNING 2 T1078.001 "Guest-account check NOT performed - the local accounts could not be read"
    del "%TEMP%\dz_guest_gap.txt" 2>nul
)
set "_GUST="
if exist "%TEMP%\dz_guest_state.txt" set /p _GUST=<"%TEMP%\dz_guest_state.txt"
del "%TEMP%\dz_guest_state.txt" 2>nul
set "_GUOK="
if defined _GUST if "!_GUST:~0,6!"=="guest=" set "_GUOK=1"
if not defined _GUOK if exist "%SCRIPT_DIR%tools\guest_account_check.ps1" (
    echo [WARNING] Guest-account check produced no verdict -- NOT performed: tools\guest_account_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 2 T1078.001 "Guest-account check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Local Password Policy --->> "%REPORT%"
echo  Command: net accounts>> "%REPORT%"
net accounts>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- All Account SIDs --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_UserAccount -EA SilentlyContinue">> "%REPORT%"
echo Get-CimInstance Win32_UserAccount -EA SilentlyContinue ^| Select-Object Name,SID,Disabled,PasswordExpires,PasswordChangeable ^| Format-List > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 2/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 2
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 2/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 2/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[3/18]%C_RESET% Scanning network connections and configuration...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [3/18] NETWORK CONFIGURATION AND LIVE CONNECTIONS>> "%REPORT%"
echo  THREAT: C2 beaconing, exfiltration, MITM proxy (T1071)>> "%REPORT%"
echo  MDDR 2023: Volt Typhoon routes C2 through SOHO routers and custom>> "%REPORT%"
echo       VPNs. Match netstat PIDs against Section 4 process list.>> "%REPORT%"
echo       HOSTS tampering redirects domains. Proxy = traffic interception.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Network Adapter Config --->> "%REPORT%"
echo  Command: ipconfig /all>> "%REPORT%"
echo  [INFO] Reference data - review for network anomalies.>> "%REPORT%"
ipconfig /all>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- All TCP/UDP Connections with PIDs --->> "%REPORT%"
echo  Command: netstat -ano>> "%REPORT%"
echo  [INFO] Full connection listing for correlation with process analysis.>> "%REPORT%"
netstat -ano>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- ESTABLISHED Connections --->> "%REPORT%"
echo  Command: powershell -File tools\system_listing.ps1 -Mode TcpEstablished   [Get-NetTCPConnection, the state read by property]>> "%REPORT%"
call :dz_listing TcpEstablished - 3 T1071 "Established TCP connections"
echo  [INFO] Review ESTABLISHED connections against known-good baselines.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- LISTENING Ports --->> "%REPORT%"
echo  Command: powershell -File tools\system_listing.ps1 -Mode TcpListening   [Get-NetTCPConnection, the state read by property]>> "%REPORT%"
call :dz_listing TcpListening - 3 T1071 "Listening TCP ports"
echo  [INFO] Review listening ports for unexpected services.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- DNS Cache (random subdomains = DNS-tunnel C2) --->> "%REPORT%"
echo  Command: ipconfig /displaydns>> "%REPORT%"
echo  [INFO] DNS cache for C2/tunneling analysis.>> "%REPORT%"
ipconfig /displaydns>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- ARP Cache --->> "%REPORT%"
echo  Command: arp -a>> "%REPORT%"
echo  [INFO] ARP table for network device mapping.>> "%REPORT%"
arp -a>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Open Network Shares --->> "%REPORT%"
echo  Command: net share>> "%REPORT%"
echo  [INFO] Network share exposure inventory.>> "%REPORT%"
net share>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Routing Table --->> "%REPORT%"
echo  Command: route print>> "%REPORT%"
echo  [INFO] Routing table for network path analysis.>> "%REPORT%"
route print>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- HOSTS File (graded by effect: blackholed security domains, redirects, local-only names) --->> "%REPORT%"
echo  Command: powershell -File tools\hosts_check.ps1>> "%REPORT%"
type "%SystemRoot%\System32\drivers\etc\hosts">> "%REPORT%" 2>&1
del "%TEMP%\dz_hosts.txt" 2>nul
del "%TEMP%\dz_hosts_gap.txt" 2>nul
del "%TEMP%\dz_hosts_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\hosts_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\hosts_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\hosts_check.ps1 not found -- HOSTS file check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 3 T1071.004 "HOSTS file check NOT performed - tool missing"
)
if not exist "%TEMP%\dz_hosts_done.txt" if exist "%SCRIPT_DIR%tools\hosts_check.ps1" (
    echo [WARNING] HOSTS file check produced no verdict -- NOT performed: tools\hosts_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 3 T1071.004 "HOSTS file check produced no verdict - NOT performed"
)
del "%TEMP%\dz_hosts_done.txt" 2>nul
if exist "%TEMP%\dz_hosts.txt" (
    set "_HOSTSSEV="
    set /p _HOSTSSEV=<"%TEMP%\dz_hosts.txt"
    call :dz_finding !_HOSTSSEV! 3 T1071.004 "Non-standard entries found in HOSTS"
    del "%TEMP%\dz_hosts.txt" 2>nul
)
if exist "%TEMP%\dz_hosts_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_hosts_gap.txt"
    call :dz_finding !_GAPSEV! 3 T1071.004 "HOSTS file NOT checked - missing or unreadable"
    del "%TEMP%\dz_hosts_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- DNS Integrity Probe (active resolution of legitimate update/security domains) --->> "%REPORT%"
if "%DNS_PROBE%"=="1" (
    echo %C_GREEN%[3/18]%C_RESET% DNS integrity probe via -dnsprobe...
    del "%TEMP%\dz_dnsprobe_warn.txt" 2>nul
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\dns_probe.ps1">> "%REPORT%" 2>&1
    rem The marker carries a VALUE: blackhole (some domains resolved, some did
    rem not, or only to a non-public address) or unverified (NOTHING resolved:
    rem offline or resolver down). An offline laptop used to raise nine
    rem blackhole WARNINGs and a ledger row; it is not a finding, and it is
    rem not an all-clear either, so the tile reads NOT VERIFIED.
    set "DNSPROBE_STATE=clean"
    set "_DNSMARK="
    if exist "%TEMP%\dz_dnsprobe_warn.txt" set /p _DNSMARK=<"%TEMP%\dz_dnsprobe_warn.txt"
    del "%TEMP%\dz_dnsprobe_warn.txt" 2>nul
    if "!_DNSMARK!"=="blackhole" (
        set "DNSPROBE_STATE=warn"
        call :dz_finding WARNING 3 T1071.004 "DNS or HOSTS blackhole of update/security domains"
    )
    if "!_DNSMARK!"=="unverified" set "DNSPROBE_STATE=unverified"
) else (
    echo  [INFO] Skipped -- enable with -dnsprobe. Resolves only legitimate update/security domains ^(never C2 IOCs^) to detect DNS/HOSTS blackholing.>> "%REPORT%"
)

echo.>> "%REPORT%"
echo --- Proxy Settings (T1090 - a proxy reads or redirects web traffic) --->> "%REPORT%"
echo  [INFO] Every signed-in account's web proxy, and the machine-wide WinHTTP proxy services use.>> "%REPORT%"
del "%TEMP%\dz_proxy_hit.txt" 2>nul
del "%TEMP%\dz_winhttp_hit.txt" 2>nul
del "%TEMP%\dz_proxy_gap.txt" 2>nul
del "%TEMP%\dz_proxy_deferred.txt" 2>nul
del "%TEMP%\dz_proxy_done.txt" 2>nul
echo  Command: powershell -File tools\proxy_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\proxy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\proxy_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\proxy_check.ps1 not found -- Proxy-settings check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 3 T1090 "Proxy-settings check NOT performed - tool missing"
)
if exist "%TEMP%\dz_proxy_hit.txt" (
    call :dz_finding WARNING 3 T1090 "Web proxy in effect"
    del "%TEMP%\dz_proxy_hit.txt" 2>nul
)
if exist "%TEMP%\dz_winhttp_hit.txt" (
    call :dz_finding WARNING 3 T1090 "Machine-wide WinHTTP proxy in effect"
    del "%TEMP%\dz_winhttp_hit.txt" 2>nul
)
if exist "%TEMP%\dz_proxy_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 3 T1090 "Proxy-settings check NOT performed - proxy settings could not be read"
    del "%TEMP%\dz_proxy_gap.txt" 2>nul
)
if exist "%TEMP%\dz_proxy_deferred.txt" (
    rem Another signed-in account's registry, refused to a standard-user token.
    set "_PXDEF=0"
    set /p _PXDEF=<"%TEMP%\dz_proxy_deferred.txt"
    set /a DEFERRED_COUNT+=!_PXDEF!
    del "%TEMP%\dz_proxy_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_proxy_done.txt" if exist "%SCRIPT_DIR%tools\proxy_check.ps1" (
    echo [WARNING] Proxy-settings check produced no verdict -- NOT performed: tools\proxy_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 3 T1090 "Proxy-settings check produced no verdict - NOT performed"
)
del "%TEMP%\dz_proxy_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Saved WiFi Profiles --->> "%REPORT%"
echo  Command: netsh wlan show profiles>> "%REPORT%"
echo  [INFO] Saved wireless network history.>> "%REPORT%"
netsh wlan show profiles>> "%REPORT%" 2>&1
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 3/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 3
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 3/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 3/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[4/18]%C_RESET% Enumerating running processes...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [4/18] RUNNING PROCESSES>> "%REPORT%"
echo  THREAT: Process injection, hollowing, masquerading (T1055)>> "%REPORT%"
echo  MDDR 2023: Volt Typhoon uses LOLBins (native Windows binaries) so>> "%REPORT%"
echo       malware appears as legitimate system tools. Any process from>> "%REPORT%"
echo       Temp, AppData, Downloads, or Public = critical IOC.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- All Processes: PID, PPID, Name, Path --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_Process"   [single bulk query]>> "%REPORT%"
echo  [INFO] Complete process tree for forensic analysis.>> "%REPORT%"
rem One bulk Win32_Process query carries ProcessId/ParentProcessId/Name/Path.
rem The previous version called Get-CimInstance once PER process to resolve the
rem parent PID (N+1 WMI round-trips) -- on a host with hundreds of processes
rem that took minutes and looked like a hang. (perf fix)
echo Get-CimInstance Win32_Process -EA SilentlyContinue ^| Select-Object @{N='Id';E={$_.ProcessId}},@{N='PPID';E={$_.ParentProcessId}},Name,@{N='Path';E={$_.ExecutablePath}} ^| Sort-Object Name ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Full Command Lines --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_Process -EA SilentlyContinue">> "%REPORT%"
echo  [INFO] Full command lines for behavioral analysis.>> "%REPORT%"
echo Get-CimInstance Win32_Process -EA SilentlyContinue ^| Select-Object Name,ProcessId,ParentProcessId,ExecutablePath,CommandLine ^| Format-List > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Running-process enumeration for the checks below --->> "%REPORT%"
:: wmic was removed in Windows 11 24H2+; the old `wmic process | findstr`
:: checks printed [OK] over zero processes when wmic was absent (false clean,
:: same class as the Section 18a/18g fix). Enumerate once via CIM; if it
:: fails, the three checks below report [SKIPPED] instead of a fake [OK].
:: NOTE: ExecutablePath only -- do NOT add CommandLine here. findstr (below)
:: hangs / goes pathological on lines over ~8KB, and full command lines
:: (Electron apps, the self-tee powershell line) blow past that. The three
:: checks below match process NAMES and PATH fragments, not args. Command-
:: line abuse patterns are handled in Section 18g via select_lines.ps1.
:: One query, two outputs (tools\proc_snapshot.ps1): stdout is the same
:: Name-PID-Path lines as before, and the process tree the masquerade check's
:: parent rule reads (PID, parent PID, creation time) comes from the SAME
:: objects, so the two can never describe different processes.
del "%TEMP%\dz_proc4_tree.tmp" 2>nul
del "%TEMP%\dz_proc4_scope.txt" 2>nul
del "%TEMP%\dz_proc4_deferred.txt" 2>nul
if not exist "%SCRIPT_DIR%tools\proc_snapshot.ps1" goto :sec4_snap_inline
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\proc_snapshot.ps1" -TreePath "%TEMP%\dz_proc4_tree.tmp" -ScopeFile "%TEMP%\dz_proc4_scope.txt" -DeferredFile "%TEMP%\dz_proc4_deferred.txt" > "%TEMP%\dz_proc4.tmp" 2>nul
goto :sec4_snap_done
:sec4_snap_inline
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Name+'  '+$_.ProcessId+'  '+$_.ExecutablePath }" > "%TEMP%\dz_proc4.tmp" 2>nul
:sec4_snap_done
set "_ENUM4="
for %%z in ("%TEMP%\dz_proc4.tmp") do if %%~zz GTR 100 set "_ENUM4=1"

echo.>> "%REPORT%"
echo --- HIGH SUSPICION: Processes from Temp, AppData, Downloads, Public --->> "%REPORT%"
echo  Command: Get-CimInstance Win32_Process ^| select_lines.ps1 \Temp\ \AppData\ \Downloads\ \$Recycle.Bin\ \RECYCLER\ \RECYCLED\ \Users\Public>> "%REPORT%"
:: \ProgramData\ removed -- legitimate vendor agents (Dropbox, OneDrive, Cisco
:: AnyConnect, EDR/AV) routinely run from there. Section 18a IOC sweep catches
:: known-bad ProgramData process names against ioc_processes.txt.
:: Trailing backslashes before a closing quote MUST be doubled ("\Temp\\"):
:: .NET argv parsing treats \" as an escaped literal quote, so "\Temp\" does
:: not close the argument and the patterns fuse into one garbage string that
:: never matches -- a silent false-negative for this whole check.
if not defined _ENUM4 goto :sec4_susp_skip
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_proc4.tmp" "\Temp\\" "\AppData\\" "\Downloads\\" "\$Recycle.Bin\\" "\RECYCLER\\" "\RECYCLED\\" "\Users\Public">> "%REPORT%" 2>&1
if errorlevel 2 (
    echo [WARNING] Suspicious-path process check NOT performed -- tools\select_lines.ps1 failed, so a process running from Temp, Downloads or Public would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 4 T1057 "Suspicious-path process check NOT performed - the matcher failed"
) else if errorlevel 1 (
    echo [OK] No processes from suspicious locations.>> "%REPORT%"
    rem A real clean answer. proc_path_grade does not run on this branch, so no
    rem state file is written -- this flag is what lets the dashboard tell a
    rem genuine all-clear from "never graded".
    set "PROCPATH_CLEAN=1"
) else (
    rem A path match alone is not a verdict. Brave, Chrome, Edge, Slack, Teams
    rem and VS Code all install per-user under AppData, so grade the matches on
    rem their signature. The grade goes to a state file and is carried to the
    rem summary dashboard in PROCPATH_STATE. The dashboard used to work the
    rem verdict out again from its own Get-CimInstance Win32_Process call, and
    rem on date 2026-09-19 the two disagreed about the same machine -- an
    rem installer finished between the two enumerations. One measurement now.
    del "%TEMP%\dz_proc4_hit.txt" 2>nul
    del "%TEMP%\dz_proc4_state.txt" 2>nul
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\proc_path_grade.ps1" -Path "%TEMP%\dz_proc4.tmp" -MarkerFile "%TEMP%\dz_proc4_hit.txt" -StateFile "%TEMP%\dz_proc4_state.txt">> "%REPORT%" 2>&1
    if exist "%TEMP%\dz_proc4_hit.txt" (
        call :dz_finding WARNING 4 T1057 "Suspicious process paths found"
        del "%TEMP%\dz_proc4_hit.txt" 2>nul
    )
)
goto :sec4_susp_done
:sec4_susp_skip
echo [WARNING] Suspicious-path process check NOT performed -- the process list could not be read, so a process running from Temp, Downloads or Public would go unseen.>> "%REPORT%"
call :dz_finding WARNING 4 T1057 "Suspicious-path process check NOT performed - the process list could not be read"
:sec4_susp_done
:: The path checks grade only processes whose path this token can read: say
:: how many that was. On a standard-user token the rest is a counted deferral.
if exist "%TEMP%\dz_proc4_scope.txt" type "%TEMP%\dz_proc4_scope.txt">> "%REPORT%"
if exist "%TEMP%\dz_proc4_deferred.txt" set /a DEFERRED_COUNT+=1
del "%TEMP%\dz_proc4_scope.txt" 2>nul
del "%TEMP%\dz_proc4_deferred.txt" 2>nul

:: Carry Section 4's verdict to the summary dashboard, the way DNSPROBE_STATE
:: already does. Read at TOP LEVEL, not inside the block above: set /p plus a
:: for /f over a VARIABLE needs neither delayed expansion nor a cmd /c. A
:: for /f BACKTICK command would run through cmd /c, which strips the leading
:: quote -- the defect that stopped :dz_ps_scan raising anything at eighteen
:: call sites.
set "PROCPATH_STATE=ungraded"
set "PROCPATH_LINE="
if exist "%TEMP%\dz_proc4_state.txt" set /p PROCPATH_LINE=<"%TEMP%\dz_proc4_state.txt"
if defined PROCPATH_LINE for /f "tokens=1,2,3,4* delims=|" %%a in ("%PROCPATH_LINE%") do (
    set "PROCPATH_STATE=%%a"
    set "PROCPATH_BAD=%%b"
    set "PROCPATH_TOTAL=%%c"
    set "PROCPATH_SEEN=%%d"
    set "PROCPATH_NAMES=%%e"
)
if "%PROCPATH_NAMES%"=="-" set "PROCPATH_NAMES="
if defined PROCPATH_CLEAN set "PROCPATH_STATE=ok"
del "%TEMP%\dz_proc4_state.txt" 2>nul

echo.>> "%REPORT%"
echo --- LOLBin Processes (mshta, certutil, regsvr32, cmstp, wscript) [T1218.005 mshta, T1218.010 regsvr32] --->> "%REPORT%"
echo  Command: Get-CimInstance Win32_Process ^| select_lines.ps1 mshta regsvr32 certutil ...>> "%REPORT%"
if not defined _ENUM4 goto :sec4_lol_skip
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_proc4.tmp" "mshta" "regsvr32" "certutil" "cmstp" "wscript" "cscript" "msiexec" "installutil">> "%REPORT%" 2>&1
if errorlevel 2 (
    echo [WARNING] LOLBin process check NOT performed -- tools\select_lines.ps1 failed, so a running mshta, regsvr32 or certutil would not be listed.>> "%REPORT%"
    call :dz_finding WARNING 4 T1218.005 "LOLBin process check NOT performed - the matcher failed"
) else if errorlevel 1 echo [OK] No LOLBin processes currently running.>> "%REPORT%"
goto :sec4_lol_done
:sec4_lol_skip
echo [WARNING] LOLBin process check NOT performed -- the process list could not be read, so a running mshta, regsvr32 or certutil would not be listed.>> "%REPORT%"
call :dz_finding WARNING 4 T1218.005 "LOLBin process check NOT performed - the process list could not be read"
:sec4_lol_done

echo.>> "%REPORT%"
echo --- Remote Monitoring and Management Tools (DPRK/Iran C2 vector) [T1219] --->> "%REPORT%"
del "%TEMP%\dz_rmm_run_hit.txt" 2>nul
del "%TEMP%\dz_rmm_inst_hit.txt" 2>nul
del "%TEMP%\dz_rmm_gap.txt" 2>nul
del "%TEMP%\dz_rmm_state.txt" 2>nul
echo  Command: powershell -File tools\rmm_check.ps1   [running: from this section's process snapshot; installed: from the Uninstall registry keys]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\rmm_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\rmm_check.ps1" -TreePath "%TEMP%\dz_proc4_tree.tmp">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\rmm_check.ps1 not found -- remote-access tool check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 4 T1219 "Remote-access tool check NOT performed - tool missing"
)
if exist "%TEMP%\dz_rmm_run_hit.txt" (
    call :dz_finding WARNING 4 T1219 "Remote-access tool running"
    del "%TEMP%\dz_rmm_run_hit.txt" 2>nul
)
if exist "%TEMP%\dz_rmm_inst_hit.txt" (
    call :dz_finding WARNING 4 T1219 "Remote-access tool installed"
    del "%TEMP%\dz_rmm_inst_hit.txt" 2>nul
)
if exist "%TEMP%\dz_rmm_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 4 T1219 "Remote-access tool check NOT performed in full - the process snapshot or an Uninstall key could not be read"
    del "%TEMP%\dz_rmm_gap.txt" 2>nul
)
set "_RMST="
if exist "%TEMP%\dz_rmm_state.txt" set /p _RMST=<"%TEMP%\dz_rmm_state.txt"
del "%TEMP%\dz_rmm_state.txt" 2>nul
if defined _RMST if "!_RMST:~0,4!"=="run=" set "RMM_STATE=!_RMST!"
if not "!RMM_STATE:~0,4!"=="run=" if exist "%SCRIPT_DIR%tools\rmm_check.ps1" (
    echo [WARNING] Remote-access tool check produced no verdict -- NOT performed: tools\rmm_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 4 T1219 "Remote-access tool check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"
echo --- System-Process Name Masquerading (T1036: a system name outside its directory, or started by the wrong parent) --->> "%REPORT%"
echo  Command: powershell -File tools\masquerade_check.ps1>> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_Process | Select-Object Name, ProcessId, ParentProcessId, SessionId, CreationDate, ExecutablePath">> "%REPORT%"
echo  Grades the SAME snapshot as the checks above: svchost, lsass, csrss, explorer and>> "%REPORT%"
echo  the other Windows names run only from fixed directories, so a familiar name from>> "%REPORT%"
echo  AppData, ProgramData, Temp or a vendor folder is an impostor by path alone.>> "%REPORT%"
echo  And by parent: Windows starts svchost.exe only from services.exe, and lsass.exe and>> "%REPORT%"
echo  services.exe only from wininit.exe, and runs one of each; a process ID reused after>> "%REPORT%"
echo  a parent exited is told apart by creation time, and the session is checked too.>> "%REPORT%"
echo  A system process whose parent has its own name and image is a copy of it -- a copy>> "%REPORT%"
echo  of LSASS is how credential dumpers read its memory; Section 12 reads the record.>> "%REPORT%"
if not defined _ENUM4 goto :sec4_masq_skip
del "%TEMP%\dz_masq.txt" 2>nul
del "%TEMP%\dz_masq_parent.txt" 2>nul
del "%TEMP%\dz_masq_count.txt" 2>nul
del "%TEMP%\dz_masq_lsacopy.txt" 2>nul
del "%TEMP%\dz_masq_copy.txt" 2>nul
del "%TEMP%\dz_masq_gap.txt" 2>nul
del "%TEMP%\dz_masq_deferred.txt" 2>nul
del "%TEMP%\dz_masq_done.txt" 2>nul
if not exist "%SCRIPT_DIR%tools\masquerade_check.ps1" (
    echo [WARNING] Masquerading check NOT performed -- tools\masquerade_check.ps1 not found, so a system-process name running from the wrong place or parent, or an LSASS copy, would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 4 T1036 "Masquerading check NOT performed - tools\masquerade_check.ps1 missing"
    goto :sec4_masq_done
)
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\masquerade_check.ps1" -Path "%TEMP%\dz_proc4.tmp" -MarkerFile "%TEMP%\dz_masq.txt" -TreePath "%TEMP%\dz_proc4_tree.tmp" -ParentMarkerFile "%TEMP%\dz_masq_parent.txt" -CountMarkerFile "%TEMP%\dz_masq_count.txt" -LsassCopyMarkerFile "%TEMP%\dz_masq_lsacopy.txt" -CopyMarkerFile "%TEMP%\dz_masq_copy.txt" -GapFile "%TEMP%\dz_masq_gap.txt" -DeferredFile "%TEMP%\dz_masq_deferred.txt" -DoneFile "%TEMP%\dz_masq_done.txt">> "%REPORT%" 2>&1
:: Each skip used to be an unraised [SKIPPED]: a missing process tree lost the
:: LSASS-copy signal with Section 4 CLEAN. A gap is its own row; a standard-
:: user token that can grade nothing is a counted deferral.
if exist "%TEMP%\dz_masq_gap.txt" (
    call :dz_finding WARNING 4 T1036 "Masquerading check NOT performed in full - the process snapshot or tree could not be graded"
    del "%TEMP%\dz_masq_gap.txt" 2>nul
)
if exist "%TEMP%\dz_masq_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_masq_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_masq_done.txt" (
    echo [WARNING] Masquerading check produced no verdict -- NOT performed: tools\masquerade_check.ps1 ran but did not finish.>> "%REPORT%"
    call :dz_finding WARNING 4 T1036 "Masquerading check produced no verdict - NOT performed"
)
del "%TEMP%\dz_masq_done.txt" 2>nul
if exist "%TEMP%\dz_masq.txt" (
    call :dz_finding WARNING 4 T1036 "System-process name running outside its canonical directory"
    del "%TEMP%\dz_masq.txt" 2>nul
)
if exist "%TEMP%\dz_masq_parent.txt" (
    call :dz_finding WARNING 4 T1036 "System-process name started by a parent Windows never uses"
    del "%TEMP%\dz_masq_parent.txt" 2>nul
)
if exist "%TEMP%\dz_masq_count.txt" (
    call :dz_finding WARNING 4 T1036 "System process Windows runs once seen twice or in the wrong session"
    del "%TEMP%\dz_masq_count.txt" 2>nul
)
if exist "%TEMP%\dz_masq_lsacopy.txt" (
    call :dz_finding CRITICAL 4 T1003.001 "LSASS copy running - a second process holding LSASS memory"
    del "%TEMP%\dz_masq_lsacopy.txt" 2>nul
)
if exist "%TEMP%\dz_masq_copy.txt" (
    call :dz_finding WARNING 4 T1055 "System process copied from its parent - error report or forked code"
    del "%TEMP%\dz_masq_copy.txt" 2>nul
)
goto :sec4_masq_done
:sec4_masq_skip
echo [WARNING] Masquerading check NOT performed -- the process list could not be read, so a system-process name running from the wrong place or parent would go unseen.>> "%REPORT%"
call :dz_finding WARNING 4 T1036 "Masquerading check NOT performed - the process list could not be read"
:sec4_masq_done
del "%TEMP%\dz_proc4.tmp" 2>nul
del "%TEMP%\dz_proc4_tree.tmp" 2>nul
set "_ENUM4="
echo.>> "%REPORT%"

:: ====================================================================

echo.>> "%REPORT%"
echo --- Loaded-Module Inspection ^(what is running INSIDE processes^) --->> "%REPORT%"
echo  Command: powershell -File tools\module_inspect.ps1>> "%REPORT%"
echo  Every persistence check reads a registry key or a file on disk. An implant>> "%REPORT%"
echo  injected into a signed host process touches neither -- this inspects the>> "%REPORT%"
echo  DLLs actually loaded in running processes ^(T1055 / T1574^).>> "%REPORT%"
rem LSA Protection is measured ONCE here -- WinInit Event 12 this boot first,
rem RunAsPPL second (tools\lsa_protection_check.ps1) -- for the lsass judgement
rem in module_inspect below and for Section 12, which prints and raises it.
rem The state file lives until Section 12 reads it; do not delete it here.
del "%TEMP%\dz_lsa_state.txt" 2>nul
del "%TEMP%\dz_lsa_lines.txt" 2>nul
if exist "%SCRIPT_DIR%tools\lsa_protection_check.ps1" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\lsa_protection_check.ps1" -Mode Measure>> "%REPORT%" 2>&1
del "%TEMP%\dz_module.txt" 2>nul
del "%TEMP%\dz_module_gap.txt" 2>nul
del "%TEMP%\dz_module_deferred.txt" 2>nul
del "%TEMP%\dz_module_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\module_inspect.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\module_inspect.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\module_inspect.ps1 not found -- Loaded-module injection check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 4 T1055 "Loaded-module injection check NOT performed - tool missing"
)
if not exist "%TEMP%\dz_module_done.txt" if exist "%SCRIPT_DIR%tools\module_inspect.ps1" (
    echo [WARNING] Loaded-module injection check produced no verdict -- NOT performed: tools\module_inspect.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 4 T1055 "Loaded-module injection check produced no verdict - NOT performed"
)
del "%TEMP%\dz_module_done.txt" 2>nul
if exist "%TEMP%\dz_module.txt" (
    set "_MODSEV="
    set /p _MODSEV=<"%TEMP%\dz_module.txt"
    call :dz_finding !_MODSEV! 4 T1055 "Suspicious DLL loaded inside a running process"
    del "%TEMP%\dz_module.txt" 2>nul
)
if exist "%TEMP%\dz_module_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_module_gap.txt"
    call :dz_finding !_GAPSEV! 4 T1055 "Loaded-module inspection NOT performed or partial - enumeration failed, or lsass unreadable with LSA Protection off or unknown"
    del "%TEMP%\dz_module_gap.txt" 2>nul
)
if exist "%TEMP%\dz_module_deferred.txt" (
    rem The tool DEFERRED the lsass check this token cannot perform: a standard
    rem user can never open lsass, so with LSA Protection off that denial is the
    rem token, not the machine. Counted as deferred, never raised.
    set "_MIDEF=0"
    set /p _MIDEF=<"%TEMP%\dz_module_deferred.txt"
    set /a DEFERRED_COUNT+=!_MIDEF!
    del "%TEMP%\dz_module_deferred.txt" 2>nul
)

:: ---- Section 4/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 4
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 4/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 4/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[5/18]%C_RESET% Checking startup and persistence locations...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [5/18] STARTUP AND PERSISTENCE MECHANISMS>> "%REPORT%"
echo  THREAT: Run keys, Winlogon hijack, IFEO, AppInit, BootExecute (T1547)>> "%REPORT%"
echo  MDDR 2023: Iranian actors use MischiefTut (PS backdoor) and BellaCiao>> "%REPORT%"
echo       (dropper) for persistence. Russian actors use HTML-smuggled payloads.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- HKCU Run Keys (current user, native + WoW6432Node) --->> "%REPORT%"
echo  Command: reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%"
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%" 2>&1
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce">> "%REPORT%" 2>&1
reg query "HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%" 2>&1
reg query "HKCU\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce">> "%REPORT%" 2>&1
reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run">> "%REPORT%" 2>&1
echo  [INFO] Review Run key entries for unexpected persistence.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- HKLM Run Keys (system, native + WoW6432Node) --->> "%REPORT%"
echo  Command: reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%"
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%" 2>&1
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\RunOnce">> "%REPORT%" 2>&1
reg query "HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\Run">> "%REPORT%" 2>&1
reg query "HKLM\Software\Wow6432Node\Microsoft\Windows\CurrentVersion\RunOnce">> "%REPORT%" 2>&1
reg query "HKLM\Software\Microsoft\Windows\CurrentVersion\Policies\Explorer\Run">> "%REPORT%" 2>&1
echo  [INFO] Review Run key entries for unexpected persistence.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- Run / RunOnce Evaluation --->> "%REPORT%"
echo  Command: powershell -File tools\boot_activesetup_check.ps1 -Part Run>> "%REPORT%"
echo  Grades every command the Run and RunOnce keys above start at sign-in>> "%REPORT%"
echo  ^(T1547.001^): which program runs, who signed it, and what it is handed.>> "%REPORT%"
del "%TEMP%\dz_cmdline_run.txt" 2>nul
del "%TEMP%\dz_cmdline_run_gap.txt" 2>nul
del "%TEMP%\dz_cmdline_run_deferred.txt" 2>nul
del "%TEMP%\dz_cmdline_run_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" -Part Run -OwnResumeName "*%SCRIPT_NAME%_resume" -OwnResumePath "%SCRIPT_PATH%" -OwnResumeWritten "%RUNONCE_CREATED%">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\boot_activesetup_check.ps1 not found -- Run-key evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Run-key evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_cmdline_run_done.txt" if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    echo [WARNING] Run-key evaluation produced no verdict -- NOT performed: tools\boot_activesetup_check.ps1 -Part Run did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Run-key evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_cmdline_run_done.txt" 2>nul
if exist "%TEMP%\dz_cmdline_run.txt" (
    rem A CRITICAL is attack-shaped content or a program in a staging folder:
    rem its own message, so the summary never calls it a likely vendor program.
    set "_RSEV="
    set /p _RSEV=<"%TEMP%\dz_cmdline_run.txt"
    if /i "!_RSEV!"=="CRITICAL" (
        call :dz_finding CRITICAL 5 T1547.001 "Run or RunOnce command with attack-shaped content or a program in a staging folder - treat as an intrusion"
    ) else (
        call :dz_finding !_RSEV! 5 T1547.001 "Run or RunOnce command this check could not account for - read the named line"
    )
    del "%TEMP%\dz_cmdline_run.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_run_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_cmdline_run_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.001 "Run-key check NOT performed in full - a key or a search-path folder could not be read"
    del "%TEMP%\dz_cmdline_run_gap.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_run_deferred.txt" (
    rem The tool DEFERRED what this standard-user token is refused (a machine
    rem Run key, a search-path folder): the token explains that, so it is
    rem counted as deferred and never raised. An administrator gets a gap.
    set "_RDEF=0"
    set /p _RDEF=<"%TEMP%\dz_cmdline_run_deferred.txt"
    set /a DEFERRED_COUNT+=!_RDEF!
    del "%TEMP%\dz_cmdline_run_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- IFEO Debugger Evaluation --->> "%REPORT%"
echo  Command: powershell -File tools\persistence_eval.ps1>> "%REPORT%"
echo  Flags any Image File Execution Options Debugger value: Windows runs the>> "%REPORT%"
echo  debugger instead of the program it names.>> "%REPORT%"
del "%TEMP%\dz_persist_hit.txt" 2>nul
del "%TEMP%\dz_persist_gap.txt" 2>nul
del "%TEMP%\dz_persist_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\persistence_eval.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\persistence_eval.ps1" -MarkerFile "%TEMP%\dz_persist_hit.txt" -DoneFile "%TEMP%\dz_persist_done.txt" -GapFile "%TEMP%\dz_persist_gap.txt">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\persistence_eval.ps1 not found -- IFEO evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547 "IFEO evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_persist_done.txt" if exist "%SCRIPT_DIR%tools\persistence_eval.ps1" (
    echo [WARNING] IFEO evaluation produced no verdict -- NOT performed: tools\persistence_eval.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547 "IFEO evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_persist_done.txt" 2>nul
if exist "%TEMP%\dz_persist_hit.txt" (
    call :dz_finding WARNING 5 T1547 "IFEO Debugger value - another program runs in place of the one it names"
    del "%TEMP%\dz_persist_hit.txt" 2>nul
)
if exist "%TEMP%\dz_persist_gap.txt" (
    call :dz_finding WARNING 5 T1547 "IFEO evaluation NOT performed in full - a key could not be read"
    del "%TEMP%\dz_persist_gap.txt" 2>nul
)
echo.>> "%REPORT%"
echo --- Startup Folder Evaluation --->> "%REPORT%"
echo  Command: powershell -File tools\boot_activesetup_check.ps1 -Part Startup>> "%REPORT%"
echo  Grades every item in this account's and the all-users Startup folders>> "%REPORT%"
echo  ^(T1547.001^): a shortcut as the command it starts, a program placed in the>> "%REPORT%"
echo  folder, and an Internet shortcut. Each item has its own line.>> "%REPORT%"
del "%TEMP%\dz_cmdline_startup.txt" 2>nul
del "%TEMP%\dz_cmdline_startup_gap.txt" 2>nul
del "%TEMP%\dz_cmdline_startup_deferred.txt" 2>nul
del "%TEMP%\dz_cmdline_startup_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" -Part Startup>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\boot_activesetup_check.ps1 not found -- Startup folder evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Startup folder evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_cmdline_startup_done.txt" if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    echo [WARNING] Startup folder evaluation produced no verdict -- NOT performed: tools\boot_activesetup_check.ps1 -Part Startup did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Startup folder evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_cmdline_startup_done.txt" 2>nul
if exist "%TEMP%\dz_cmdline_startup.txt" (
    rem A CRITICAL is attack-shaped content or a program in a staging folder:
    rem its own message, so the summary never calls it a likely vendor program.
    set "_STSEV="
    set /p _STSEV=<"%TEMP%\dz_cmdline_startup.txt"
    if /i "!_STSEV!"=="CRITICAL" (
        call :dz_finding CRITICAL 5 T1547.001 "Startup item with attack-shaped content or a program in a staging folder - treat as an intrusion"
    ) else (
        call :dz_finding !_STSEV! 5 T1547.001 "Startup item this check could not account for - read the named line"
    )
    del "%TEMP%\dz_cmdline_startup.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_startup_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_cmdline_startup_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.001 "Startup folder check NOT performed in full - a folder or a search-path folder could not be read"
    del "%TEMP%\dz_cmdline_startup_gap.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_startup_deferred.txt" (
    rem The tool DEFERRED what this standard-user token is refused (the
    rem all-users folder, a search-path folder): counted, never raised.
    set "_STDEF=0"
    set /p _STDEF=<"%TEMP%\dz_cmdline_startup_deferred.txt"
    set /a DEFERRED_COUNT+=!_STDEF!
    del "%TEMP%\dz_cmdline_startup_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- AppCert DLL Evaluation --->> "%REPORT%"
echo  Command: powershell -File tools\startup_eval.ps1>> "%REPORT%"
echo  Evaluates AppCert DLLs ^(T1546.009^) -- the uncovered sibling of AppInit_DLLs.>> "%REPORT%"
del "%TEMP%\dz_appcert.txt" 2>nul
del "%TEMP%\dz_appcert_gap.txt" 2>nul
del "%TEMP%\dz_startup_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\startup_eval.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\startup_eval.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\startup_eval.ps1 not found -- AppCert DLL evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1546.009 "AppCert DLL evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_startup_done.txt" if exist "%SCRIPT_DIR%tools\startup_eval.ps1" (
    echo [WARNING] AppCert DLL evaluation produced no verdict -- NOT performed: tools\startup_eval.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1546.009 "AppCert DLL evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_startup_done.txt" 2>nul
if exist "%TEMP%\dz_appcert.txt" (
    set "_ASEV="
    set /p _ASEV=<"%TEMP%\dz_appcert.txt"
    call :dz_finding !_ASEV! 5 T1546.009 "AppCert DLL registered - loads into every CreateProcess caller"
    del "%TEMP%\dz_appcert.txt" 2>nul
)
if exist "%TEMP%\dz_appcert_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_appcert_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1546.009 "AppCertDlls check NOT performed - key unreadable"
    del "%TEMP%\dz_appcert_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Long-tail Persistence Points ^(evaluated^) --->> "%REPORT%"
echo  Command: powershell -File tools\persistence_extra.ps1>> "%REPORT%"
echo  Netsh helpers ^(T1546.007^), print processors ^(T1547.012^), port monitors>> "%REPORT%"
echo  ^(T1547.010^), BITS jobs ^(T1197^), PowerShell profiles ^(T1546.013^) and time>> "%REPORT%"
echo  providers ^(T1547.003^) -- subsystem load points nothing audited before.>> "%REPORT%"
echo  A BITS job can also run the other way: a job whose TransferType is Upload>> "%REPORT%"
echo  is a file queued to LEAVE this machine over HTTP ^(T1048^), by a Windows>> "%REPORT%"
echo  service, under its owner's account.>> "%REPORT%"
echo  Command: powershell -Command "Get-BitsTransfer -AllUsers | Select-Object DisplayName,OwnerAccount,TransferType,JobState">> "%REPORT%"
del "%TEMP%\dz_netsh.txt" 2>nul
del "%TEMP%\dz_netsh_gap.txt" 2>nul
del "%TEMP%\dz_printproc.txt" 2>nul
del "%TEMP%\dz_printproc_gap.txt" 2>nul
del "%TEMP%\dz_portmon.txt" 2>nul
del "%TEMP%\dz_portmon_gap.txt" 2>nul
del "%TEMP%\dz_bits.txt" 2>nul
del "%TEMP%\dz_bitsupload.txt" 2>nul
del "%TEMP%\dz_bitsupload_gap.txt" 2>nul
del "%TEMP%\dz_bits_gap.txt" 2>nul
del "%TEMP%\dz_psprofile.txt" 2>nul
del "%TEMP%\dz_psprofile_gap.txt" 2>nul
del "%TEMP%\dz_timeprov.txt" 2>nul
del "%TEMP%\dz_timeprov_gap.txt" 2>nul
del "%TEMP%\dz_persist_extra_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\persistence_extra.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\persistence_extra.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\persistence_extra.ps1 not found -- Long-tail persistence evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1546.007 "Long-tail persistence evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_persist_extra_done.txt" if exist "%SCRIPT_DIR%tools\persistence_extra.ps1" (
    echo [WARNING] Long-tail persistence evaluation produced no verdict -- NOT performed: tools\persistence_extra.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1546.007 "Long-tail persistence evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_persist_extra_done.txt" 2>nul
if exist "%TEMP%\dz_netsh.txt" (
    set "_NSHSEV="
    set /p _NSHSEV=<"%TEMP%\dz_netsh.txt"
    call :dz_finding !_NSHSEV! 5 T1546.007 "Netsh helper DLL is not Microsoft-signed - loads whenever netsh.exe runs"
    del "%TEMP%\dz_netsh.txt" 2>nul
)
if exist "%TEMP%\dz_netsh_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_netsh_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1546.007 "Netsh helper check NOT performed - key unreadable"
    del "%TEMP%\dz_netsh_gap.txt" 2>nul
)
if exist "%TEMP%\dz_printproc.txt" (
    set "_PPRSEV="
    set /p _PPRSEV=<"%TEMP%\dz_printproc.txt"
    call :dz_finding !_PPRSEV! 5 T1547.012 "Print processor DLL is not Microsoft-signed - loaded by the SYSTEM spooler"
    del "%TEMP%\dz_printproc.txt" 2>nul
)
if exist "%TEMP%\dz_printproc_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_printproc_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.012 "Print processor check NOT performed or partial - key or driver value unreadable"
    del "%TEMP%\dz_printproc_gap.txt" 2>nul
)
if exist "%TEMP%\dz_portmon.txt" (
    set "_PMNSEV="
    set /p _PMNSEV=<"%TEMP%\dz_portmon.txt"
    call :dz_finding !_PMNSEV! 5 T1547.010 "Port monitor DLL is not Microsoft-signed - loaded by the SYSTEM spooler"
    del "%TEMP%\dz_portmon.txt" 2>nul
)
if exist "%TEMP%\dz_portmon_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_portmon_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.010 "Port monitor check NOT performed or partial - key or driver value unreadable"
    del "%TEMP%\dz_portmon_gap.txt" 2>nul
)
if exist "%TEMP%\dz_bits.txt" (
    set "_BTSSEV="
    set /p _BTSSEV=<"%TEMP%\dz_bits.txt"
    call :dz_finding !_BTSSEV! 5 T1197 "BITS job with a notify command line or an unusually long lifetime"
    del "%TEMP%\dz_bits.txt" 2>nul
)
if exist "%TEMP%\dz_bitsupload.txt" (
    rem Its own row: a job queued to upload is not what the T1197 row names.
    set "_BUPSEV="
    set /p _BUPSEV=<"%TEMP%\dz_bitsupload.txt"
    call :dz_finding !_BUPSEV! 5 T1048 "BITS upload job - a file is queued to leave this machine"
    del "%TEMP%\dz_bitsupload.txt" 2>nul
)
if exist "%TEMP%\dz_bitsupload_gap.txt" (
    rem The direction gap belongs to the row it is a gap in, T1048, not T1197.
    set "_BUGSEV="
    set /p _BUGSEV=<"%TEMP%\dz_bitsupload_gap.txt"
    call :dz_finding !_BUGSEV! 5 T1048 "BITS upload direction NOT checked - the transfer direction could not be read"
    del "%TEMP%\dz_bitsupload_gap.txt" 2>nul
)
if exist "%TEMP%\dz_bits_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_bits_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1197 "BITS job check NOT performed or partial - module unavailable or job properties unreadable"
    del "%TEMP%\dz_bits_gap.txt" 2>nul
)
if exist "%TEMP%\dz_psprofile.txt" (
    set "_PRFSEV="
    set /p _PRFSEV=<"%TEMP%\dz_psprofile.txt"
    call :dz_finding !_PRFSEV! 5 T1546.013 "PowerShell profile script contains suspicious content"
    del "%TEMP%\dz_psprofile.txt" 2>nul
)
if exist "%TEMP%\dz_psprofile_gap.txt" (
    rem A profile that could not be read is its own row: what it runs is unknown.
    call :dz_finding WARNING 5 T1546.013 "PowerShell profile check NOT performed in full - a profile could not be read"
    del "%TEMP%\dz_psprofile_gap.txt" 2>nul
)
if exist "%TEMP%\dz_timeprov.txt" (
    set "_TMPSEV="
    set /p _TMPSEV=<"%TEMP%\dz_timeprov.txt"
    call :dz_finding !_TMPSEV! 5 T1547.003 "Time provider DLL is not Microsoft-signed - loaded by W32Time as SYSTEM"
    del "%TEMP%\dz_timeprov.txt" 2>nul
)
if exist "%TEMP%\dz_timeprov_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_timeprov_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.003 "Time provider check NOT performed or partial - key or driver value unreadable"
    del "%TEMP%\dz_timeprov_gap.txt" 2>nul
)

:: --- What BITS recorded about transfers that are already over (T1197/T1048) ---
echo.>> "%REPORT%"
echo --- What BITS recorded about finished transfers ^(T1197, T1048^) --->> "%REPORT%"
echo  The check above reads the jobs BITS has QUEUED. A job that completed or>> "%REPORT%"
echo  was cancelled is gone from that list, so a transfer that already happened>> "%REPORT%"
echo  leaves only what Windows wrote in its own log. Field names come from this>> "%REPORT%"
echo  machine's provider schema, not from an assumption in this tool.>> "%REPORT%"
echo  Command: powershell -Command "Get-WinEvent -LogName 'Microsoft-Windows-Bits-Client/Operational' -MaxEvents 40 | Select-Object TimeCreated,Id,LevelDisplayName">> "%REPORT%"
del "%TEMP%\dz_bitshist.txt" 2>nul
del "%TEMP%\dz_bitshist_up.txt" 2>nul
del "%TEMP%\dz_bitshist_gap.txt" 2>nul
del "%TEMP%\dz_bitshist_deferred.txt" 2>nul
del "%TEMP%\dz_bitshist_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\bits_history.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\bits_history.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\bits_history.ps1 not found -- what BITS recorded about finished transfers NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 5 T1197 "BITS transfer history NOT checked - tool missing"
)
if not exist "%TEMP%\dz_bitshist_done.txt" if exist "%SCRIPT_DIR%tools\bits_history.ps1" (
    echo [WARNING] BITS transfer history check produced no verdict -- NOT performed: tools\bits_history.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1197 "BITS transfer history check produced no verdict - NOT performed"
)
del "%TEMP%\dz_bitshist_done.txt" 2>nul
if exist "%TEMP%\dz_bitshist.txt" (
    set "_BHSEV="
    set /p _BHSEV=<"%TEMP%\dz_bitshist.txt"
    call :dz_finding !_BHSEV! 5 T1197 "BITS recorded a transfer to a bare address, into an autostart folder, or driven by a program in a staging folder"
    del "%TEMP%\dz_bitshist.txt" 2>nul
)
if exist "%TEMP%\dz_bitshist_up.txt" (
    rem Its own row: a transfer that already left is not what the T1197 row names.
    set "_BHUSEV="
    set /p _BHUSEV=<"%TEMP%\dz_bitshist_up.txt"
    call :dz_finding !_BHUSEV! 5 T1048 "BITS recorded an upload that has already happened - a file left this machine"
    del "%TEMP%\dz_bitshist_up.txt" 2>nul
)
if exist "%TEMP%\dz_bitshist_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_bitshist_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1197 "BITS transfer history NOT checked or partial - its log or field names unreadable"
    del "%TEMP%\dz_bitshist_gap.txt" 2>nul
)
if exist "%TEMP%\dz_bitshist_deferred.txt" (
    rem A standard-user token may not read this channel: a deferral, counted,
    rem never a ledger row.
    set "_BHDEF=0"
    set /p _BHDEF=<"%TEMP%\dz_bitshist_deferred.txt"
    set /a DEFERRED_COUNT+=!_BHDEF!
    del "%TEMP%\dz_bitshist_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Logon / Unlock Persistence Vectors --->> "%REPORT%"
echo  Command: powershell -File tools\logon_persistence.ps1>> "%REPORT%"
echo  Winlogon Notify, Network Provider (NPPSPY), and Credential Provider DLLs>> "%REPORT%"
echo  -- registry vectors that run at the logon/unlock screen (LogonUI).>> "%REPORT%"
del "%TEMP%\dz_logon_notify.txt" 2>nul
del "%TEMP%\dz_logon_netprov.txt" 2>nul
del "%TEMP%\dz_logon_credprov.txt" 2>nul
del "%TEMP%\dz_logon_lsa.txt" 2>nul
del "%TEMP%\dz_logon_scr.txt" 2>nul
del "%TEMP%\dz_logon_logonscript.txt" 2>nul
del "%TEMP%\dz_logon_gap.txt" 2>nul
del "%TEMP%\dz_logon_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\logon_persistence.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\logon_persistence.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\logon_persistence.ps1 not found -- Logon and unlock persistence check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.004 "Logon and unlock persistence check NOT performed - tool missing"
)
if not exist "%TEMP%\dz_logon_done.txt" if exist "%SCRIPT_DIR%tools\logon_persistence.ps1" (
    echo [WARNING] Logon and unlock persistence check produced no verdict -- NOT performed: tools\logon_persistence.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.004 "Logon and unlock persistence check produced no verdict - NOT performed"
)
del "%TEMP%\dz_logon_done.txt" 2>nul
if exist "%TEMP%\dz_logon_notify.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_notify.txt"
    call :dz_finding !_LSEV! 5 T1547.004 "Winlogon Notify package present (fires on logon/unlock)"
    del "%TEMP%\dz_logon_notify.txt" 2>nul
)
if exist "%TEMP%\dz_logon_netprov.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_netprov.txt"
    call :dz_finding !_LSEV! 5 T1556.008 "Non-default network provider DLL (cleartext credential capture)"
    del "%TEMP%\dz_logon_netprov.txt" 2>nul
)
if exist "%TEMP%\dz_logon_credprov.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_credprov.txt"
    call :dz_finding !_LSEV! 5 T1547 "Suspicious credential provider DLL (logon/unlock capture)"
    del "%TEMP%\dz_logon_credprov.txt" 2>nul
)
if exist "%TEMP%\dz_logon_lsa.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_lsa.txt"
    call :dz_finding !_LSEV! 5 T1556.002 "Suspicious LSA package DLL (credential capture in lsass)"
    del "%TEMP%\dz_logon_lsa.txt" 2>nul
)
if exist "%TEMP%\dz_logon_scr.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_scr.txt"
    call :dz_finding !_LSEV! 5 T1546.002 "Screensaver hijack or unlock without password"
    del "%TEMP%\dz_logon_scr.txt" 2>nul
)
if exist "%TEMP%\dz_logon_logonscript.txt" (
    set "_LSEV="
    set /p _LSEV=<"%TEMP%\dz_logon_logonscript.txt"
    call :dz_finding !_LSEV! 5 T1037.001 "UserInitMprLogonScript logon script set"
    del "%TEMP%\dz_logon_logonscript.txt" 2>nul
)
if exist "%TEMP%\dz_logon_gap.txt" (
    rem A gap is its own row, beside a finding or alone: a logon key could not be read.
    call :dz_finding WARNING 5 T1547.004 "Logon and unlock persistence check NOT performed in full - a logon key could not be read"
    del "%TEMP%\dz_logon_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Other Accounts' Run Keys (every other account on this PC, graded) --->> "%REPORT%"
echo  Command: powershell -File tools\persistence_eval.ps1 -Part OtherAccounts>> "%REPORT%"
echo  Grades the Run/RunOnce values of every OTHER account the way HKCU's are graded.>> "%REPORT%"
echo  Signed-in accounts are read under HKEY_USERS. A signed-out account is read from a>> "%REPORT%"
echo  COPY of its registry taken from a Volume Shadow Copy, so its own file is never>> "%REPORT%"
echo  opened -- only with -readSignedOut on an elevated run; otherwise it is named, unread.>> "%REPORT%"
del "%TEMP%\dz_persist_other_hit.txt" 2>nul
del "%TEMP%\dz_persist_other_gap.txt" 2>nul
del "%TEMP%\dz_persist_other_deferred.txt" 2>nul
del "%TEMP%\dz_persist_other_done.txt" 2>nul
if "%READ_SIGNED_OUT%"=="1" if "%READONLY_MODE%"=="0" (
    echo  [INFO] -readSignedOut: signed-out accounts are copied from a Volume Shadow Copy. If shadow-copy storage is full, Windows deletes the OLDEST restore point to make room, and security software or IT may raise an intrusion alert for esentutl /vss.>> "%REPORT%"
    echo  %C_YELLOW%[NOTE]%C_RESET% -readSignedOut: copying signed-out accounts' registries from a Volume Shadow Copy. If shadow-copy storage is full Windows deletes your OLDEST restore point; security software or IT may raise an alert.
)
set "_LSO="
set "_LRO="
if "%READ_SIGNED_OUT%"=="1" if "%READONLY_MODE%"=="0" set "_LSO=-LoadSignedOut"
if "%READONLY_MODE%"=="1" set "_LRO=-ReadOnly"
if exist "%SCRIPT_DIR%tools\persistence_eval.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\persistence_eval.ps1" -Part OtherAccounts -MarkerFile "%TEMP%\dz_persist_other_hit.txt" -GapFile "%TEMP%\dz_persist_other_gap.txt" -DeferredFile "%TEMP%\dz_persist_other_deferred.txt" -DoneFile "%TEMP%\dz_persist_other_done.txt" %_LSO% %_LRO% >> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\persistence_eval.ps1 not found -- Other accounts' Run-key check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Other accounts' Run-key check NOT performed - tool missing"
)
if exist "%TEMP%\dz_persist_other_hit.txt" (
    call :dz_finding WARNING 5 T1547.001 "Suspicious Run-key autorun in another account"
    del "%TEMP%\dz_persist_other_hit.txt" 2>nul
)
if exist "%TEMP%\dz_persist_other_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 5 T1547.001 "Other accounts' Run-key check NOT performed - an account's registry could not be read"
    del "%TEMP%\dz_persist_other_gap.txt" 2>nul
)
if exist "%TEMP%\dz_persist_other_deferred.txt" (
    set "_PODEF=0"
    set /p _PODEF=<"%TEMP%\dz_persist_other_deferred.txt"
    set /a DEFERRED_COUNT+=!_PODEF!
    del "%TEMP%\dz_persist_other_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_persist_other_done.txt" if exist "%SCRIPT_DIR%tools\persistence_eval.ps1" (
    echo [WARNING] Other accounts' Run-key check produced no verdict -- NOT performed: tools\persistence_eval.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "Other accounts' Run-key check produced no verdict - NOT performed"
)
del "%TEMP%\dz_persist_other_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Winlogon Hijack Check --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit>> "%REPORT%"
echo     SAFE - Userinit : C:\Windows\system32\userinit.exe,>> "%REPORT%"
echo     SAFE - Shell    : explorer.exe>> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Userinit>> "%REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon" /v Shell>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- AppInit_DLLs (non-empty = DLL loaded into every GUI process) --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs>> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs>> "%REPORT%" 2>&1
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows NT\CurrentVersion\Windows" /v AppInit_DLLs>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Winlogon / AppInit Integrity (evaluated) --->> "%REPORT%"
del "%TEMP%\dz_winlogon_hit.txt" 2>nul
del "%TEMP%\dz_appinit_hit.txt" 2>nul
del "%TEMP%\dz_winlogon_missing.txt" 2>nul
del "%TEMP%\dz_winlogon_gap.txt" 2>nul
del "%TEMP%\dz_appinit_gap.txt" 2>nul
del "%TEMP%\dz_winlogon_state.txt" 2>nul
echo  Command: powershell -File tools\reg_policy_check.ps1 -Check Winlogon>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\reg_policy_check.ps1" -Check Winlogon>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\reg_policy_check.ps1 not found -- Winlogon and AppInit_DLLs checks NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.004 "Winlogon and AppInit_DLLs checks NOT performed - tool missing"
)
if exist "%TEMP%\dz_winlogon_hit.txt" (
    call :dz_finding CRITICAL 5 T1547.004 "Winlogon Userinit or Shell modified"
    del "%TEMP%\dz_winlogon_hit.txt" 2>nul
)
if exist "%TEMP%\dz_appinit_hit.txt" (
    call :dz_finding CRITICAL 5 T1546.010 "AppInit_DLLs set - DLL injected into every GUI process"
    del "%TEMP%\dz_appinit_hit.txt" 2>nul
)
if exist "%TEMP%\dz_winlogon_missing.txt" (
    call :dz_finding WARNING 5 T1547.004 "Winlogon Userinit or Shell value missing - it exists on every Windows"
    del "%TEMP%\dz_winlogon_missing.txt" 2>nul
)
if exist "%TEMP%\dz_winlogon_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent value is not a gap.
    call :dz_finding WARNING 5 T1547.004 "Winlogon Userinit and Shell check NOT performed - the Winlogon key could not be read"
    del "%TEMP%\dz_winlogon_gap.txt" 2>nul
)
if exist "%TEMP%\dz_appinit_gap.txt" (
    call :dz_finding WARNING 5 T1546.010 "AppInit_DLLs check NOT performed - the registry key could not be read"
    del "%TEMP%\dz_appinit_gap.txt" 2>nul
)
set "_WLST="
if exist "%TEMP%\dz_winlogon_state.txt" set /p _WLST=<"%TEMP%\dz_winlogon_state.txt"
del "%TEMP%\dz_winlogon_state.txt" 2>nul
if defined _WLST if "!_WLST:~0,9!"=="userinit=" set "WINLOGON_STATE=!_WLST!"
if not "!WINLOGON_STATE:~0,9!"=="userinit=" if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    echo [WARNING] Winlogon and AppInit_DLLs checks produced no verdict -- NOT performed: tools\reg_policy_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.004 "Winlogon and AppInit_DLLs checks produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- BootExecute / Active Setup Evaluation --->> "%REPORT%"
echo  Command: powershell -File tools\boot_activesetup_check.ps1>> "%REPORT%"
echo  Grades the native programs Session Manager runs before Windows starts>> "%REPORT%"
echo  ^(BootExecute and its siblings, T1547.001^) and the StubPath commands Active>> "%REPORT%"
echo  Setup runs at each user's next sign-in ^(T1547.014^). The raw values follow.>> "%REPORT%"
del "%TEMP%\dz_bootexec.txt" 2>nul
del "%TEMP%\dz_bootexec_gap.txt" 2>nul
del "%TEMP%\dz_activesetup.txt" 2>nul
del "%TEMP%\dz_activesetup_gap.txt" 2>nul
del "%TEMP%\dz_activesetup_deferred.txt" 2>nul
del "%TEMP%\dz_bootas_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\boot_activesetup_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\boot_activesetup_check.ps1 not found -- BootExecute and Active Setup evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "BootExecute and Active Setup evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_bootas_done.txt" if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    echo [WARNING] BootExecute and Active Setup evaluation produced no verdict -- NOT performed: tools\boot_activesetup_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 5 T1547.001 "BootExecute and Active Setup evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_bootas_done.txt" 2>nul
if exist "%TEMP%\dz_bootexec.txt" (
    set "_BSEV="
    set /p _BSEV=<"%TEMP%\dz_bootexec.txt"
    call :dz_finding !_BSEV! 5 T1547.001 "Boot program entry not confirmed as Windows' own disk check - read it before the next restart"
    del "%TEMP%\dz_bootexec.txt" 2>nul
)
if exist "%TEMP%\dz_bootexec_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_bootexec_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.001 "BootExecute check NOT performed in full - a Session Manager key or value could not be read"
    del "%TEMP%\dz_bootexec_gap.txt" 2>nul
)
if exist "%TEMP%\dz_activesetup.txt" (
    set "_ASSEV="
    set /p _ASSEV=<"%TEMP%\dz_activesetup.txt"
    call :dz_finding !_ASSEV! 5 T1547.014 "Active Setup StubPath this check could not account for - read the named line"
    del "%TEMP%\dz_activesetup.txt" 2>nul
)
if exist "%TEMP%\dz_activesetup_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_activesetup_gap.txt"
    call :dz_finding !_GAPSEV! 5 T1547.014 "Active Setup check NOT performed in full - a key, a component or a search-path folder could not be read"
    del "%TEMP%\dz_activesetup_gap.txt" 2>nul
)
if exist "%TEMP%\dz_activesetup_deferred.txt" (
    rem The tool DEFERRED search-path folders this standard-user token is
    rem refused: the token explains that, so it is counted as deferred and
    rem never raised. An administrator token gets a raised gap instead.
    set "_ASDEF=0"
    set /p _ASDEF=<"%TEMP%\dz_activesetup_deferred.txt"
    set /a DEFERRED_COUNT+=!_ASDEF!
    del "%TEMP%\dz_activesetup_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- BootExecute, raw ^(graded above^) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v BootExecute>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Session Manager" /v BootExecute>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Active Setup StubPath, raw ^(graded above^) --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s ^| findstr /i /c:"StubPath">> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Active Setup\Installed Components" /s | findstr /i /c:"StubPath">> "%REPORT%" 2>&1
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 5/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 5
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 5/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 5/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[6/18]%C_RESET% Enumerating scheduled tasks...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [6/18] SCHEDULED TASKS>> "%REPORT%"
echo  THREAT: Task-based persistence (T1053.005)>> "%REPORT%"
echo  MDDR 2023: Flax Typhoon and Volt Typhoon use scheduled tasks that>> "%REPORT%"
echo       launch programs from TEMP. Microsoft MDDR recommends marking>> "%REPORT%"
echo       such tasks as unsafe for investigation.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Full Task Listing --->> "%REPORT%"
echo  Command: powershell -File tools\scheduled_tasks_full.ps1>> "%REPORT%"
echo  [INFO] Complete scheduled task inventory.>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1">> "%REPORT%" 2>&1
) else (
    schtasks /query /fo LIST /v>> "%REPORT%" 2>&1
)

echo.>> "%REPORT%"
echo --- CRITICAL: Tasks with Actions in Suspicious Paths --->> "%REPORT%"
echo  Command: powershell -File tools\scheduled_tasks_full.ps1 -Mode Suspicious>> "%REPORT%"
rem Clear every marker and the state so the dashboard reflects THIS run.
for %%m in (crit gap deferred state) do del "%TEMP%\dz_susptask_%%m.txt" 2>nul
set "SUSPTASK_STATE=ungraded"
set "SUSPTASK_N=0"
if exist "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" -Mode Suspicious>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\scheduled_tasks_full.ps1 not found -- scheduled-task check NOT performed. The schtasks listing below is truncated and ungraded.>> "%REPORT%"
    call :dz_finding WARNING 6 T1053.005 "Scheduled-task check NOT performed - tool missing"
    schtasks /query /fo CSV /v 2>nul | findstr /i /c:"\Temp" /c:"\AppData" /c:"\Downloads" /c:"\Users\Public" /c:"\ProgramData\update">> "%REPORT%" 2>&1
)
if exist "%TEMP%\dz_susptask_crit.txt" (
    call :dz_finding CRITICAL 6 T1053.005 "Scheduled task in a suspicious location, unsigned or hard-coded path"
    del "%TEMP%\dz_susptask_crit.txt" 2>nul
)
if exist "%TEMP%\dz_susptask_gap.txt" (
    rem The task list was not read: a gap row, never a PASS tile.
    call :dz_finding WARNING 6 T1053.005 "Scheduled-task check NOT performed - the task list could not be read or came back empty"
    del "%TEMP%\dz_susptask_gap.txt" 2>nul
)
if exist "%TEMP%\dz_susptask_deferred.txt" (
    set "_STDEF=0"
    set /p _STDEF=<"%TEMP%\dz_susptask_deferred.txt"
    set /a DEFERRED_COUNT+=!_STDEF!
    del "%TEMP%\dz_susptask_deferred.txt" 2>nul
)
set "SUSPTASK_LINE="
if exist "%TEMP%\dz_susptask_state.txt" set /p SUSPTASK_LINE=<"%TEMP%\dz_susptask_state.txt"
del "%TEMP%\dz_susptask_state.txt" 2>nul
if defined SUSPTASK_LINE for /f "tokens=1,2,3,4 delims==," %%a in ("%SUSPTASK_LINE%") do (
    if "%%a"=="tasks" set "SUSPTASK_STATE=%%b"
    if "%%c"=="n" set "SUSPTASK_N=%%d"
)
if "!SUSPTASK_STATE!"=="ungraded" if exist "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" (
    echo [WARNING] Scheduled-task check produced no verdict -- NOT performed: tools\scheduled_tasks_full.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 6 T1053.005 "Scheduled-task check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Tasks Running as SYSTEM --->> "%REPORT%"
echo  Command: powershell -File tools\scheduled_tasks_full.ps1 -Mode System>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\scheduled_tasks_full.ps1" -Mode System>> "%REPORT%" 2>&1
) else (
    schtasks /query /fo CSV /v 2>nul | findstr /i /c:"SYSTEM">> "%REPORT%" 2>&1
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 6/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 6
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 6/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 6/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[7/18]%C_RESET% Auditing Windows services...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [7/18] WINDOWS SERVICES AUDIT>> "%REPORT%"
echo  THREAT: Malicious service, unquoted path (T1543.003)>> "%REPORT%"
echo  MDDR 2023: DPRK actors installed RMM tools as services for C2.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Services: what Windows starts, and the DLL its service hosts load --->> "%REPORT%"
echo  Command: powershell -File tools\boot_activesetup_check.ps1 -Part Service>> "%REPORT%"
echo  Grades every Win32 service's ImagePath under>> "%REPORT%"
echo  HKLM\SYSTEM\CurrentControlSet\Services ^(T1543.003^): which program runs,>> "%REPORT%"
echo  who signed it, and what it is handed -- and, for a service that runs>> "%REPORT%"
echo  inside svchost.exe or lsass.exe, the ServiceDll that host loads.>> "%REPORT%"
echo  Kernel drivers are left to the driver audit ^(Section 18^).>> "%REPORT%"
del "%TEMP%\dz_cmdline_svc.txt" 2>nul
del "%TEMP%\dz_cmdline_svc_gap.txt" 2>nul
del "%TEMP%\dz_cmdline_svc_deferred.txt" 2>nul
del "%TEMP%\dz_cmdline_svc_env.txt" 2>nul
del "%TEMP%\dz_cmdline_svc_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" -Part Service>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\boot_activesetup_check.ps1 not found -- Service evaluation NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 7 T1543.003 "Service evaluation NOT performed - tool missing"
)
if not exist "%TEMP%\dz_cmdline_svc_done.txt" if exist "%SCRIPT_DIR%tools\boot_activesetup_check.ps1" (
    echo [WARNING] Service evaluation produced no verdict -- NOT performed: tools\boot_activesetup_check.ps1 -Part Service did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 7 T1543.003 "Service evaluation produced no verdict - NOT performed"
)
del "%TEMP%\dz_cmdline_svc_done.txt" 2>nul
if exist "%TEMP%\dz_cmdline_svc.txt" (
    rem A CRITICAL is attack-shaped content or a program or DLL in a staging
    rem folder: its own message, so the summary never calls it a vendor service.
    set "_SVSEV="
    set /p _SVSEV=<"%TEMP%\dz_cmdline_svc.txt"
    if /i "!_SVSEV!"=="CRITICAL" (
        call :dz_finding CRITICAL 7 T1543.003 "Service with attack-shaped content or a program or DLL in a staging folder - treat as an intrusion"
    ) else (
        call :dz_finding !_SVSEV! 7 T1543.003 "Service this check could not account for - read the named line"
    )
    del "%TEMP%\dz_cmdline_svc.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_svc_env.txt" (
    rem A machine environment value that hides text after a NUL: its own
    rem row, since no service line is what raised it.
    set "_SVENV="
    set /p _SVENV=<"%TEMP%\dz_cmdline_svc_env.txt"
    call :dz_finding !_SVENV! 7 T1543.003 "Machine environment value hides text after a NUL - read the named line in Section 7"
    del "%TEMP%\dz_cmdline_svc_env.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_svc_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_cmdline_svc_gap.txt"
    call :dz_finding !_GAPSEV! 7 T1543.003 "Service check NOT performed in full - read the NOT performed lines in Section 7"
    del "%TEMP%\dz_cmdline_svc_gap.txt" 2>nul
)
if exist "%TEMP%\dz_cmdline_svc_deferred.txt" (
    rem The tool DEFERRED what this standard-user token is refused (a service
    rem key, an MSIX package only an administrator can look up): the token
    rem explains that, so it is counted as deferred and never raised.
    set "_SVDEF=0"
    set /p _SVDEF=<"%TEMP%\dz_cmdline_svc_deferred.txt"
    set /a DEFERRED_COUNT+=!_SVDEF!
    del "%TEMP%\dz_cmdline_svc_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Unquoted Service Paths with Spaces --->> "%REPORT%"
del "%TEMP%\dz_unquoted_crit.txt" 2>nul
del "%TEMP%\dz_unquoted_warn.txt" 2>nul
del "%TEMP%\dz_unquoted_gap.txt" 2>nul
del "%TEMP%\dz_unquoted_deferred.txt" 2>nul
del "%TEMP%\dz_unquoted_state.txt" 2>nul
echo  Command: powershell -File tools\unquoted_service_check.ps1   [reads each service ImagePath under HKLM\SYSTEM\CurrentControlSet\Services, then who can write where Windows looks first]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\unquoted_service_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\unquoted_service_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\unquoted_service_check.ps1 not found -- unquoted service path check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 7 T1574.009 "Unquoted service path check NOT performed - tool missing"
)
if exist "%TEMP%\dz_unquoted_crit.txt" (
    call :dz_finding CRITICAL 7 T1574.009 "Unquoted service path - a file already sits where Windows looks first"
    del "%TEMP%\dz_unquoted_crit.txt" 2>nul
)
if exist "%TEMP%\dz_unquoted_warn.txt" (
    call :dz_finding WARNING 7 T1574.009 "Unquoted service path a non-administrator can hijack"
    del "%TEMP%\dz_unquoted_warn.txt" 2>nul
)
if exist "%TEMP%\dz_unquoted_gap.txt" (
    call :dz_finding WARNING 7 T1574.009 "Unquoted service path check NOT performed - the service registry could not be read"
    del "%TEMP%\dz_unquoted_gap.txt" 2>nul
)
if exist "%TEMP%\dz_unquoted_deferred.txt" (
    set "_UQDEF=0"
    set /p _UQDEF=<"%TEMP%\dz_unquoted_deferred.txt"
    set /a DEFERRED_COUNT+=!_UQDEF!
    del "%TEMP%\dz_unquoted_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_unquoted_state.txt" set /p _TS=<"%TEMP%\dz_unquoted_state.txt"
del "%TEMP%\dz_unquoted_state.txt" 2>nul
if defined _TS if "!_TS:~0,3!"=="uq=" set "UNQUOTED_STATE=!_TS!"
if not "!UNQUOTED_STATE:~0,3!"=="uq=" if exist "%SCRIPT_DIR%tools\unquoted_service_check.ps1" (
    echo [WARNING] Unquoted service path check produced no verdict -- NOT performed: tools\unquoted_service_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 7 T1574.009 "Unquoted service path check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- All Services State --->> "%REPORT%"
echo  Command: sc query type= all state= all>> "%REPORT%"
echo  [INFO] Complete service inventory.>> "%REPORT%"
sc query type= all state= all>> "%REPORT%" 2>&1
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 7/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 7
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 7/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 7/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[8/18]%C_RESET% Checking firewall configuration...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [8/18] WINDOWS FIREWALL CONFIGURATION>> "%REPORT%"
echo  THREAT: Disabled firewall or rogue allow rules (T1562.004)>> "%REPORT%"
echo  MDDR 2023: Russian and Iranian actors added inbound rules to keep>> "%REPORT%"
echo       backdoor access open post-compromise.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- All Firewall Profile Status --->> "%REPORT%"
echo  Command: netsh advfirewall show allprofiles>> "%REPORT%"
echo  [INFO] Complete firewall profile configuration.>> "%REPORT%"
netsh advfirewall show allprofiles>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Inbound ALLOW Rules --->> "%REPORT%"
echo  Command: powershell -File tools\firewall_rules_list.ps1 -View InboundAllow   [Get-NetFirewallRule and its filters, read by property]>> "%REPORT%"
call :dz_fwrules InboundAllow

echo.>> "%REPORT%"
echo --- Outbound BLOCK Rules --->> "%REPORT%"
echo  Command: powershell -File tools\firewall_rules_list.ps1 -View OutboundBlock   [Get-NetFirewallRule and its filters, read by property]>> "%REPORT%"
call :dz_fwrules OutboundBlock

echo.>> "%REPORT%"
echo --- Firewall Profile State (evaluated) --->> "%REPORT%"
echo  Command: powershell -Command "Get-NetFirewallProfile -PolicyStore ActiveStore"   [the effective state, Group Policy included]>> "%REPORT%"
echo  Command: powershell -File tools\firewall_state_check.ps1>> "%REPORT%"
del "%TEMP%\dz_fw_hit.txt" 2>nul
del "%TEMP%\dz_fwsvc_hit.txt" 2>nul
del "%TEMP%\dz_fw_gap.txt" 2>nul
del "%TEMP%\dz_fw_deferred.txt" 2>nul
del "%TEMP%\dz_fw_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\firewall_state_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\firewall_state_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\firewall_state_check.ps1 not found -- firewall-state check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 8 T1562.004 "Firewall-state check NOT performed - tool missing"
)
if exist "%TEMP%\dz_fw_hit.txt" (
    call :dz_finding CRITICAL 8 T1562.004 "Windows Firewall disabled on one or more profiles"
    del "%TEMP%\dz_fw_hit.txt" 2>nul
)
if exist "%TEMP%\dz_fwsvc_hit.txt" (
    rem Its own row and its own fix: profiles cannot be switched on without the service.
    call :dz_finding CRITICAL 8 T1562.004 "Windows Firewall service mpssvc not running - no profile filters"
    del "%TEMP%\dz_fwsvc_hit.txt" 2>nul
)
if exist "%TEMP%\dz_fw_gap.txt" (
    rem A gap is its own row: the firewall profiles could not be read.
    call :dz_finding WARNING 8 T1562.004 "Firewall-state check NOT performed - the firewall state could not be read"
    del "%TEMP%\dz_fw_gap.txt" 2>nul
)
if exist "%TEMP%\dz_fw_deferred.txt" (
    set "_FWDEF=0"
    set /p _FWDEF=<"%TEMP%\dz_fw_deferred.txt"
    set /a DEFERRED_COUNT+=!_FWDEF!
    del "%TEMP%\dz_fw_deferred.txt" 2>nul
)
set "_FWST="
if exist "%TEMP%\dz_fw_state.txt" set /p _FWST=<"%TEMP%\dz_fw_state.txt"
del "%TEMP%\dz_fw_state.txt" 2>nul
if defined _FWST if "!_FWST:~0,3!"=="fw=" set "FW_STATE=!_FWST!"
if not "!FW_STATE:~0,3!"=="fw=" if exist "%SCRIPT_DIR%tools\firewall_state_check.ps1" (
    echo [WARNING] Firewall-state check produced no verdict -- NOT performed: tools\firewall_state_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 8 T1562.004 "Firewall-state check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 8/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 8
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 8/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 8/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[9/18]%C_RESET% Checking Defender and AV configuration...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [9/18] WINDOWS DEFENDER AND ANTIVIRUS STATUS>> "%REPORT%"
echo  THREAT: AV disabled, tampered, exclusion abuse (T1562.001)>> "%REPORT%"
echo  MDDR 2023: Nation-state actors add exclusions as first step after>> "%REPORT%"
echo       gaining admin, making Defender blind to their implants.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Defender Core Status --->> "%REPORT%"
echo  Command: powershell -Command "Get-MpComputerStatus">> "%REPORT%"
echo Get-MpComputerStatus ^| Select-Object AMServiceEnabled,AntispywareEnabled,AntivirusEnabled,RealTimeProtectionEnabled,IoavProtectionEnabled,NISEnabled,OnAccessProtectionEnabled,IsTamperProtected,AMEngineVersion,AntivirusSignatureLastUpdated ^| Format-List > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Defender Disabled Flags --->> "%REPORT%"
echo  Command: powershell -Command "Get-MpPreference">> "%REPORT%"
echo Get-MpPreference ^| Select-Object DisableRealtimeMonitoring,DisableBehaviorMonitoring,DisableIOAVProtection,DisableScriptScanning,DisableBlockAtFirstSeen,MAPSReporting ^| Format-List > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
echo.>> "%REPORT%"
echo.>> "%REPORT%"
echo --- Endpoint Telemetry: what is installed, and is it running? --->> "%REPORT%"
echo  Command: powershell -File tools\edr_presence.ps1>> "%REPORT%"
echo  Defender is not the only thing that can watch this machine -- and an agent>> "%REPORT%"
echo  that is INSTALLED BUT STOPPED is a finding, because someone chose to>> "%REPORT%"
echo  protect this PC and that protection is not running now. Absence of EDR is>> "%REPORT%"
echo  reported as context, not as a fault: most home machines have none.>> "%REPORT%"
del "%TEMP%\dz_edr.txt" 2>nul
del "%TEMP%\dz_edr_gap.txt" 2>nul
del "%TEMP%\dz_edr_deferred.txt" 2>nul
del "%TEMP%\dz_edr_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\edr_presence.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\edr_presence.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\edr_presence.ps1 not found -- Endpoint telemetry check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Endpoint telemetry check NOT performed - tool missing"
)
if not exist "%TEMP%\dz_edr_done.txt" if exist "%SCRIPT_DIR%tools\edr_presence.ps1" (
    echo [WARNING] Endpoint telemetry check produced no verdict -- NOT performed: tools\edr_presence.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Endpoint telemetry check produced no verdict - NOT performed"
)
del "%TEMP%\dz_edr_done.txt" 2>nul
if exist "%TEMP%\dz_edr.txt" (
    set "_EDRSEV="
    set /p _EDRSEV=<"%TEMP%\dz_edr.txt"
    call :dz_finding !_EDRSEV! 9 T1562.001 "Endpoint protection agent installed but not running"
    del "%TEMP%\dz_edr.txt" 2>nul
)
if exist "%TEMP%\dz_edr_gap.txt" (
    rem An agent service the service manager would not answer for, or Security Center.
    call :dz_finding WARNING 9 T1562.001 "Endpoint-agent check NOT performed in full - agent services or Security Center could not be queried"
    del "%TEMP%\dz_edr_gap.txt" 2>nul
)
if exist "%TEMP%\dz_edr_deferred.txt" (
    set "_EDDEF=0"
    set /p _EDDEF=<"%TEMP%\dz_edr_deferred.txt"
    set /a DEFERRED_COUNT+=!_EDDEF!
    del "%TEMP%\dz_edr_deferred.txt" 2>nul
)

echo --- Defender Core Status: EVALUATED --->> "%REPORT%"
echo THREAT: the two field dumps above are EVIDENCE, not a verdict. Until this>> "%REPORT%"
echo check existed, "RealTimeProtectionEnabled : False" and "IsTamperProtected : False">> "%REPORT%"
echo were printed into the report and reached no verdict at all -- the>> "%REPORT%"
echo section could still say CLEAN on a machine whose antivirus had been switched>> "%REPORT%"
echo off, which is the first thing an intruder does after gaining admin.>> "%REPORT%"
echo  Command: powershell -File tools\defender_core_check.ps1   [evaluates Get-MpComputerStatus + Get-MpPreference]>> "%REPORT%"
del "%TEMP%\dz_defcore.txt" 2>nul
del "%TEMP%\dz_defcore_state.txt" 2>nul
del "%TEMP%\dz_defcore_gap.txt" 2>nul
del "%TEMP%\dz_defcore_deferred.txt" 2>nul
del "%TEMP%\dz_defflags_gap.txt" 2>nul
del "%TEMP%\dz_defcore_why.txt" 2>nul
if exist "%SCRIPT_DIR%tools\defender_core_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\defender_core_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\defender_core_check.ps1 not found -- Defender core status NOT evaluated.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender core status not evaluated - tools\defender_core_check.ps1 missing"
)
if exist "%TEMP%\dz_defcore.txt" (
    set "_DCSEV="
    set /p _DCSEV=<"%TEMP%\dz_defcore.txt"
    call :dz_finding !_DCSEV! 9 T1562.001 "Defender core protection disabled, passive without a replacement, or tampered with"
    del "%TEMP%\dz_defcore.txt" 2>nul
)
if exist "%TEMP%\dz_defcore_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 9 T1562.001 "Defender core status check NOT performed - Defender did not answer and no other antivirus is registered"
    del "%TEMP%\dz_defcore_gap.txt" 2>nul
)
if exist "%TEMP%\dz_defcore_deferred.txt" (
    set "_DCDEF=0"
    set /p _DCDEF=<"%TEMP%\dz_defcore_deferred.txt"
    set /a DEFERRED_COUNT+=!_DCDEF!
    del "%TEMP%\dz_defcore_deferred.txt" 2>nul
)
if exist "%TEMP%\dz_defflags_gap.txt" (
    rem The disable-flags half failed on its own: its own row, never "core status".
    call :dz_finding WARNING 9 T1562.001 "Defender disable-flags check NOT performed - Get-MpPreference did not answer and no other antivirus is registered"
    del "%TEMP%\dz_defflags_gap.txt" 2>nul
)
:: Why each half was not graded (ok^|deferred^|otherav^|gap): the tiles and the
:: ASR block state the reason rather than guess it.
set "DEFCORE_WHYS=ungraded"
set "DEFCORE_WHYF=ungraded"
set "_DCWHY="
if exist "%TEMP%\dz_defcore_why.txt" set /p _DCWHY=<"%TEMP%\dz_defcore_why.txt"
if defined _DCWHY for /f "tokens=1,2 delims=|" %%a in ("%_DCWHY%") do (
    set "DEFCORE_WHYS=%%a"
    set "DEFCORE_WHYF=%%b"
)
del "%TEMP%\dz_defcore_why.txt" 2>nul
:: Carry this check's verdict to the summary dashboard (the PROCPATH_STATE /
:: DNSPROBE_STATE idiom): the real-time tile states what Section 9 found instead
:: of calling Get-MpComputerStatus a second time. The old tile had no
:: passive-mode handling and read CRIT on a machine where another antivirus
:: owns protection, while this section printed INFO; the remediation script
:: then keyed off that tile text. State line: mode|realtime|graded, the mode
:: reduced to letters and spaces by the tool, every field always present.
set "DEFCORE_MODE=unknown"
set "DEFCORE_RT=0"
set "DEFCORE_GRADED=0"
set "DEFCORE_TAMPER=0"
set "DEFCORE_SIGAGE=-1"
set "DEFCORE_LINE="
if exist "%TEMP%\dz_defcore_state.txt" set /p DEFCORE_LINE=<"%TEMP%\dz_defcore_state.txt"
if defined DEFCORE_LINE for /f "tokens=1,2,3,4,5 delims=|" %%a in ("%DEFCORE_LINE%") do (
    set "DEFCORE_MODE=%%a"
    set "DEFCORE_RT=%%b"
    set "DEFCORE_GRADED=%%c"
    set "DEFCORE_TAMPER=%%d"
    set "DEFCORE_SIGAGE=%%e"
)
del "%TEMP%\dz_defcore_state.txt" 2>nul
:: A tool that died before its state line wrote no verdict and no gap:
:: say so and raise it. Every exit of defender_core_check.ps1 writes the state.
if not defined DEFCORE_LINE if exist "%SCRIPT_DIR%tools\defender_core_check.ps1" (
    echo [WARNING] Defender status check produced no verdict -- NOT performed: tools\defender_core_check.ps1 ran but wrote no state line.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender status check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- CRITICAL: Defender Exclusions (paths, processes, extensions) --->> "%REPORT%"
echo THREAT: An exclusion is the quietest way to blind an antivirus (T1562.001): nothing>> "%REPORT%"
echo is switched off and every status flag still reads on, but whatever lives under an>> "%REPORT%"
echo excluded path, runs as an excluded process or carries an excluded extension is>> "%REPORT%"
echo never scanned. Every exclusion below is listed for you to confirm it is yours.>> "%REPORT%"
echo  Command: powershell -File tools\defender_exclusions_check.ps1   [evaluates (Get-MpPreference).ExclusionPath, ExclusionProcess and ExclusionExtension]>> "%REPORT%"
del "%TEMP%\dz_defexcl.txt" 2>nul
del "%TEMP%\dz_defexcl_state.txt" 2>nul
del "%TEMP%\dz_defexcl_gap.txt" 2>nul
del "%TEMP%\dz_defexcl_deferred.txt" 2>nul
del "%TEMP%\dz_defexcl_why.txt" 2>nul
if exist "%SCRIPT_DIR%tools\defender_exclusions_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\defender_exclusions_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\defender_exclusions_check.ps1 not found -- Defender exclusions NOT evaluated.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender exclusions not evaluated - tools\defender_exclusions_check.ps1 missing"
)
rem Defender exclusions are an attacker's way to blind AV (T1562.001); a
rem [WARNING] here must count toward Section 9's verdict and the exit code.
if exist "%TEMP%\dz_defexcl.txt" (
    set "_DXSEV="
    set /p _DXSEV=<"%TEMP%\dz_defexcl.txt"
    call :dz_finding !_DXSEV! 9 T1562.001 "Defender exclusions configured"
    del "%TEMP%\dz_defexcl.txt" 2>nul
)
if exist "%TEMP%\dz_defexcl_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 9 T1562.001 "Defender exclusions check NOT performed - the exclusion lists could not be read"
    del "%TEMP%\dz_defexcl_gap.txt" 2>nul
)
if exist "%TEMP%\dz_defexcl_deferred.txt" (
    set "_DXDEF=0"
    set /p _DXDEF=<"%TEMP%\dz_defexcl_deferred.txt"
    set /a DEFERRED_COUNT+=!_DXDEF!
    del "%TEMP%\dz_defexcl_deferred.txt" 2>nul
)
set "DEFEXCL_WHY=ungraded"
if exist "%TEMP%\dz_defexcl_why.txt" set /p DEFEXCL_WHY=<"%TEMP%\dz_defexcl_why.txt"
del "%TEMP%\dz_defexcl_why.txt" 2>nul
:: Carry the counts to the dashboard (the DEFCORE_* idiom): the exclusion tiles
:: state what this section found instead of calling Get-MpPreference a second
:: time. The old tile re-measured, printed NOTHING when the query failed (an
:: all-clear by omission) and never showed extension exclusions.
:: State line: graded|paths|processes|extensions, four integers, always present.
set "DEFEXCL_GRADED=0"
set "DEFEXCL_PATHS=0"
set "DEFEXCL_PROCS=0"
set "DEFEXCL_EXTS=0"
set "DEFEXCL_LINE="
if exist "%TEMP%\dz_defexcl_state.txt" set /p DEFEXCL_LINE=<"%TEMP%\dz_defexcl_state.txt"
if defined DEFEXCL_LINE for /f "tokens=1,2,3,4 delims=|" %%a in ("%DEFEXCL_LINE%") do (
    set "DEFEXCL_GRADED=%%a"
    set "DEFEXCL_PATHS=%%b"
    set "DEFEXCL_PROCS=%%c"
    set "DEFEXCL_EXTS=%%d"
)
del "%TEMP%\dz_defexcl_state.txt" 2>nul
:: A tool that died before its state line wrote no verdict and no gap:
:: say so and raise it. Every exit of defender_exclusions_check.ps1 writes the state.
if not defined DEFEXCL_LINE if exist "%SCRIPT_DIR%tools\defender_exclusions_check.ps1" (
    echo [WARNING] Defender exclusions check produced no verdict -- NOT performed: tools\defender_exclusions_check.ps1 ran but wrote no state line.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender exclusions check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Attack Surface Reduction Rules Audit (T1566.001 / T1003.001 / T1068) --->> "%REPORT%"
echo THREAT: With no ASR rules in Block mode, Office-macro droppers, LSASS credential>> "%REPORT%"
echo theft, and vulnerable-driver loads are stopped by signature detection alone.>> "%REPORT%"
echo  Command: powershell -File tools\asr_rules_check.ps1>> "%REPORT%"
del "%TEMP%\dz_asr_hit.txt" 2>nul
del "%TEMP%\dz_asr_gap.txt" 2>nul
del "%TEMP%\dz_asr_deferred.txt" 2>nul
del "%TEMP%\dz_asr_state.txt" 2>nul
del "%TEMP%\dz_asr_lsass_mode.txt" 2>nul
rem The rules were a staged block that graded whatever Get-MpPreference
rem returned. A standard-user token is shown masked Defender settings, so an
rem empty rule list there was read as "no rules": the tool grades only what
rem a store really showed, and defers the rest.
set "_ASROA="
if "!DEFCORE_WHYF!"=="otherav" set "_ASROA=-OtherAv"
if exist "%SCRIPT_DIR%tools\asr_rules_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\asr_rules_check.ps1" !_ASROA!>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\asr_rules_check.ps1 not found -- Defender ASR rules check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender ASR rules check NOT performed - tool missing"
)
if exist "%TEMP%\dz_asr_hit.txt" (
    call :dz_finding WARNING 9 T1562.001 "Defender ASR rules absent or not in Block mode"
    del "%TEMP%\dz_asr_hit.txt" 2>nul
)
if exist "%TEMP%\dz_asr_gap.txt" (
    call :dz_finding WARNING 9 T1562.001 "Defender ASR rules check NOT performed - Get-MpPreference did not answer"
    del "%TEMP%\dz_asr_gap.txt" 2>nul
)
if exist "%TEMP%\dz_asr_deferred.txt" (
    set "_ASRDEF=0"
    set /p _ASRDEF=<"%TEMP%\dz_asr_deferred.txt"
    set /a DEFERRED_COUNT+=!_ASRDEF!
    del "%TEMP%\dz_asr_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_asr_state.txt" set /p _TS=<"%TEMP%\dz_asr_state.txt"
del "%TEMP%\dz_asr_state.txt" 2>nul
set "ASR_STATE=ungraded"
if defined _TS if "!_TS:~0,4!"=="asr=" set "ASR_STATE=!_TS!"
if not "!ASR_STATE:~0,4!"=="asr=" if exist "%SCRIPT_DIR%tools\asr_rules_check.ps1" (
    echo [WARNING] Defender ASR rules check produced no verdict -- NOT performed: tools\asr_rules_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 9 T1562.001 "Defender ASR rules check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Defender Threat Detection History --->> "%REPORT%"
del "%TEMP%\dz_mpdet_crit.txt" 2>nul
del "%TEMP%\dz_mpdet_warn.txt" 2>nul
del "%TEMP%\dz_mpdet_gap.txt" 2>nul
del "%TEMP%\dz_mpdet_deferred.txt" 2>nul
del "%TEMP%\dz_mpdet_state.txt" 2>nul
set "_MPOA="
if "!DEFCORE_WHYF!"=="otherav" set "_MPOA=-OtherAv"
echo  Command: powershell -File tools\defender_detections_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\defender_detections_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\defender_detections_check.ps1" !_MPOA!>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\defender_detections_check.ps1 not found -- Defender detection history NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 9 T1204.002 "Defender detection history NOT checked - tool missing"
)
if exist "%TEMP%\dz_mpdet_crit.txt" (
    call :dz_finding CRITICAL 9 T1204.002 "Defender detected malware it did not remove"
    del "%TEMP%\dz_mpdet_crit.txt" 2>nul
)
if exist "%TEMP%\dz_mpdet_warn.txt" (
    call :dz_finding WARNING 9 T1204.002 "Defender detected and removed malware"
    del "%TEMP%\dz_mpdet_warn.txt" 2>nul
)
if exist "%TEMP%\dz_mpdet_gap.txt" (
    call :dz_finding WARNING 9 T1204.002 "Defender detection history NOT checked - it could not be read"
    del "%TEMP%\dz_mpdet_gap.txt" 2>nul
)
if exist "%TEMP%\dz_mpdet_deferred.txt" (
    set "_MPDEF=0"
    set /p _MPDEF=<"%TEMP%\dz_mpdet_deferred.txt"
    set /a DEFERRED_COUNT+=!_MPDEF!
    del "%TEMP%\dz_mpdet_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_mpdet_state.txt" set /p _TS=<"%TEMP%\dz_mpdet_state.txt"
del "%TEMP%\dz_mpdet_state.txt" 2>nul
if defined _TS if "!_TS:~0,4!"=="det=" set "MPDET_STATE=!_TS!"
if not "!MPDET_STATE:~0,4!"=="det=" if exist "%SCRIPT_DIR%tools\defender_detections_check.ps1" (
    echo [WARNING] Defender detection history produced no verdict -- NOT performed: tools\defender_detections_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 9 T1204.002 "Defender detection history produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 9/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 9
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 9/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 9/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[10/18]%C_RESET% Checking SMB and remote access...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [10/18] SMB, RDP AND REMOTE ACCESS>> "%REPORT%"
echo  THREAT: EternalBlue SMBv1, RDP brute force (T1021, CVE-2017-0144)>> "%REPORT%"
echo  MDDR 2023: Russian actors phished then password-sprayed across NATO>> "%REPORT%"
echo       member states. Forest Blizzard used Exchange Web Services>> "%REPORT%"
echo       to access mailboxes post-compromise with modified folder perms.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- SMBv1 Status (MUST be Disabled) --->> "%REPORT%"
echo  Command: powershell -Command "Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol">> "%REPORT%"
echo try{Get-WindowsOptionalFeature -Online -FeatureName SMB1Protocol ^| Select-Object FeatureName,State ^| Format-List}catch{'Unable to query SMBv1 state.'} > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- SMB Server Security Config --->> "%REPORT%"
echo  Command: powershell -Command "Get-SmbServerConfiguration">> "%REPORT%"
echo Get-SmbServerConfiguration ^| Select-Object EnableSMB1Protocol,EnableSMB2Protocol,RequireSecuritySignature,RejectUnencryptedAccess,EnableSecuritySignature ^| Format-List > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- RDP Status: fDenyTSConnections (0=ON, 1=OFF) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server" /v fDenyTSConnections>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- RDP NLA: UserAuthentication=1=NLA ON (required) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp" /v UserAuthentication>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- WinRM and SSH Status --->> "%REPORT%"
echo  Command: sc query WinRM>> "%REPORT%"
sc query WinRM>> "%REPORT%" 2>nul
echo  Command: sc query sshd>> "%REPORT%"
sc query sshd>> "%REPORT%" 2>&1
echo [INFO] The lines above are sc.exe output as it came. The verdict on OpenSSH Server is in Section 18.>> "%REPORT%"
echo.>> "%REPORT%"
echo --- Remote-Access Exposure (evaluated) --->> "%REPORT%"
echo  Command: powershell -File tools\smb1_check.ps1>> "%REPORT%"
del "%TEMP%\dz_smb1_hit.txt" 2>nul
del "%TEMP%\dz_rdpnla_hit.txt" 2>nul
del "%TEMP%\dz_winrm_hit.txt" 2>nul
del "%TEMP%\dz_smb1_gap.txt" 2>nul
del "%TEMP%\dz_smb1_inst.txt" 2>nul
del "%TEMP%\dz_smb1_deferred.txt" 2>nul
del "%TEMP%\dz_smb1_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\smb1_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\smb1_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\smb1_check.ps1 not found -- SMBv1 check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 10 T1210 "SMBv1 check NOT performed - tool missing"
)
del "%TEMP%\dz_rdpnla_pol.txt" 2>nul
del "%TEMP%\dz_rdp_missing.txt" 2>nul
del "%TEMP%\dz_rdp_gap.txt" 2>nul
del "%TEMP%\dz_rdp_state.txt" 2>nul
echo  Command: powershell -File tools\reg_policy_check.ps1 -Check Rdp>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\reg_policy_check.ps1" -Check Rdp>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\reg_policy_check.ps1 not found -- RDP check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 10 T1021.001 "RDP check NOT performed - tool missing"
)
echo  Command: powershell -File tools\winrm_check.ps1>> "%REPORT%"
del "%TEMP%\dz_winrm_gap.txt" 2>nul
del "%TEMP%\dz_winrm_deferred.txt" 2>nul
del "%TEMP%\dz_winrm_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\winrm_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\winrm_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\winrm_check.ps1 not found -- WinRM check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 10 T1021.006 "WinRM check NOT performed - tool missing"
)
if exist "%TEMP%\dz_smb1_hit.txt" (
    call :dz_finding CRITICAL 10 T1210 "SMBv1 enabled - EternalBlue exposure"
    del "%TEMP%\dz_smb1_hit.txt" 2>nul
)
if exist "%TEMP%\dz_smb1_inst.txt" (
    rem The component is installed and the setting was not seen: a WARNING, never the CRITICAL.
    call :dz_finding WARNING 10 T1210 "SMBv1 server component installed - server configuration unreadable"
    del "%TEMP%\dz_smb1_inst.txt" 2>nul
)
if exist "%TEMP%\dz_smb1_gap.txt" (
    rem A gap is its own row: the SMB server state could not be read.
    call :dz_finding WARNING 10 T1210 "SMBv1 check NOT performed - the SMB server state could not be read"
    del "%TEMP%\dz_smb1_gap.txt" 2>nul
)
if exist "%TEMP%\dz_smb1_deferred.txt" (
    set "_SMDEF=0"
    set /p _SMDEF=<"%TEMP%\dz_smb1_deferred.txt"
    set /a DEFERRED_COUNT+=!_SMDEF!
    del "%TEMP%\dz_smb1_deferred.txt" 2>nul
)
set "_SMST="
if exist "%TEMP%\dz_smb1_state.txt" set /p _SMST=<"%TEMP%\dz_smb1_state.txt"
del "%TEMP%\dz_smb1_state.txt" 2>nul
if defined _SMST if "!_SMST:~0,5!"=="smb1=" set "SMB1_STATE=!_SMST!"
if not "!SMB1_STATE:~0,5!"=="smb1=" if exist "%SCRIPT_DIR%tools\smb1_check.ps1" (
    echo [WARNING] SMBv1 check produced no verdict -- NOT performed: tools\smb1_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 10 T1210 "SMBv1 check produced no verdict - NOT performed"
)
if exist "%TEMP%\dz_rdpnla_hit.txt" (
    call :dz_finding WARNING 10 T1021.001 "RDP enabled without NLA"
    del "%TEMP%\dz_rdpnla_hit.txt" 2>nul
)
if exist "%TEMP%\dz_rdpnla_pol.txt" (
    rem Worded apart from the row above on purpose: the NLA fix triggers off that one, and a local change cannot override policy.
    call :dz_finding WARNING 10 T1021.001 "RDP without NLA - switched off by Group Policy"
    del "%TEMP%\dz_rdpnla_pol.txt" 2>nul
)
if exist "%TEMP%\dz_rdp_missing.txt" (
    call :dz_finding WARNING 10 T1021.001 "fDenyTSConnections value missing - whether RDP is on cannot be read"
    del "%TEMP%\dz_rdp_missing.txt" 2>nul
)
if exist "%TEMP%\dz_rdp_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent policy key is not a gap.
    call :dz_finding WARNING 10 T1021.001 "RDP check NOT performed - a Terminal Services key could not be read or holds an undefined value"
    del "%TEMP%\dz_rdp_gap.txt" 2>nul
)
set "_RDST="
if exist "%TEMP%\dz_rdp_state.txt" set /p _RDST=<"%TEMP%\dz_rdp_state.txt"
del "%TEMP%\dz_rdp_state.txt" 2>nul
if defined _RDST if "!_RDST:~0,4!"=="rdp=" set "RDP_STATE=!_RDST!"
if not "!RDP_STATE:~0,4!"=="rdp=" if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    echo [WARNING] RDP check produced no verdict -- NOT performed: tools\reg_policy_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 10 T1021.001 "RDP check produced no verdict - NOT performed"
)
if exist "%TEMP%\dz_winrm_hit.txt" (
    call :dz_finding WARNING 10 T1021.006 "WinRM running - remote PowerShell enabled"
    del "%TEMP%\dz_winrm_hit.txt" 2>nul
)
if exist "%TEMP%\dz_winrm_gap.txt" (
    rem A gap is its own row: the WinRM service could not be queried.
    call :dz_finding WARNING 10 T1021.006 "WinRM check NOT performed - the WinRM service could not be queried"
    del "%TEMP%\dz_winrm_gap.txt" 2>nul
)
if exist "%TEMP%\dz_winrm_deferred.txt" (
    set "_WRDEF=0"
    set /p _WRDEF=<"%TEMP%\dz_winrm_deferred.txt"
    set /a DEFERRED_COUNT+=!_WRDEF!
    del "%TEMP%\dz_winrm_deferred.txt" 2>nul
)
set "_WRST="
if exist "%TEMP%\dz_winrm_state.txt" set /p _WRST=<"%TEMP%\dz_winrm_state.txt"
del "%TEMP%\dz_winrm_state.txt" 2>nul
if defined _WRST if "!_WRST:~0,6!"=="winrm=" set "WINRM_STATE=!_WRST!"
if not "!WINRM_STATE:~0,6!"=="winrm=" if exist "%SCRIPT_DIR%tools\winrm_check.ps1" (
    echo [WARNING] WinRM check produced no verdict -- NOT performed: tools\winrm_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 10 T1021.006 "WinRM check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

:: ====================================================================

echo.>> "%REPORT%"
echo --- Covert Monitoring ^(is someone watching this person?^) --->> "%REPORT%"
echo  Command: powershell -File tools\stalkerware_check.ps1>> "%REPORT%"
echo  Models an attacker who wants the PERSON rather than the machine: hidden>> "%REPORT%"
echo  accounts, silent RDP shadowing, camera/mic/location grants, and consumer>> "%REPORT%"
echo  monitoring products. Often signed, legitimate software used abusively -->> "%REPORT%"
echo  which is exactly why the rest of the audit walks past it.>> "%REPORT%"
del "%TEMP%\dz_stalkerware.txt" 2>nul
del "%TEMP%\dz_stalkerware_gap.txt" 2>nul
del "%TEMP%\dz_stalkerware_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\stalkerware_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\stalkerware_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\stalkerware_check.ps1 not found -- covert-monitoring check NOT performed: hidden accounts, silent shadowing and monitoring software were not checked.>> "%REPORT%"
    call :dz_finding WARNING 10 T1564.002 "Covert-monitoring check NOT performed - tool missing"
)
if exist "%TEMP%\dz_stalkerware.txt" (
    set "_SWSEV="
    set /p _SWSEV=<"%TEMP%\dz_stalkerware.txt"
    call :dz_finding !_SWSEV! 10 T1564.002 "Possible covert monitoring - hidden account, silent shadowing, or monitoring software"
    del "%TEMP%\dz_stalkerware.txt" 2>nul
)
if exist "%TEMP%\dz_stalkerware_gap.txt" (
    rem A gap is its own row, beside a finding or alone: a source did not answer.
    call :dz_finding WARNING 10 T1564.002 "Covert-monitoring check NOT performed in full - a source it reads could not be read"
    del "%TEMP%\dz_stalkerware_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_stalkerware_done.txt" if exist "%SCRIPT_DIR%tools\stalkerware_check.ps1" (
    echo [WARNING] Covert-monitoring check produced no verdict -- NOT performed: tools\stalkerware_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 10 T1564.002 "Covert-monitoring check produced no verdict - NOT performed"
)
del "%TEMP%\dz_stalkerware_done.txt" 2>nul

:: ---- Section 10/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 10
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 10/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 10/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[11/18]%C_RESET% Checking PowerShell security...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [11/18] POWERSHELL SECURITY CONFIGURATION>> "%REPORT%"
echo  THREAT: PSv2 downgrade, AMSI bypass, encoded commands (T1059.001)>> "%REPORT%"
echo  MDDR 2023: Iranian Mint Sandstorm used MischiefTut - a custom PS>> "%REPORT%"
echo       backdoor for recon and tool delivery. Check history for:>> "%REPORT%"
echo       IEX, DownloadString, -enc, -Bypass, Add-MpPreference.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Execution Policy All Scopes --->> "%REPORT%"
echo  Command: powershell -Command "Get-ExecutionPolicy -List | Format-Table -AutoSize">> "%REPORT%"
echo Get-ExecutionPolicy -List ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- PowerShell Version Table --->> "%REPORT%"
echo  Command: powershell -Command "$PSVersionTable | Format-Table -AutoSize">> "%REPORT%"
echo $PSVersionTable ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- PSv2 Engine Status (MUST be Disabled) --->> "%REPORT%"
echo  Command: tools\psv2_check.ps1   [tries: powershell -Version 2, DISM, CIM, registry engine key]>> "%REPORT%"
del "%TEMP%\dz_psv2_hit.txt" 2>nul
del "%TEMP%\dz_psv2_state.txt" 2>nul
del "%TEMP%\dz_psv2_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\psv2_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\psv2_check.ps1" -MarkerFile "%TEMP%\dz_psv2_hit.txt" -StateFile "%TEMP%\dz_psv2_state.txt" -GapFile "%TEMP%\dz_psv2_gap.txt">> "%REPORT%" 2>&1
    rem The state file is written on every path that reaches a verdict; the
    rem dashboard reads it later, so it is only tested here, not deleted.
    if not exist "%TEMP%\dz_psv2_state.txt" (
        echo [WARNING] PSv2 engine check produced no verdict -- NOT performed: tools\psv2_check.ps1 ran but wrote no state.>> "%REPORT%"
        call :dz_finding WARNING 11 T1059.001 "PSv2 engine check produced no verdict - NOT performed"
    )
) else (
    echo [WARNING] PSv2 engine check NOT performed -- tools\psv2_check.ps1 not found, so an AMSI downgrade path would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 11 T1059.001 "PSv2 engine check NOT performed - tools\psv2_check.ps1 missing"
)
if exist "%TEMP%\dz_psv2_hit.txt" (
    call :dz_finding WARNING 11 T1059.001 "PowerShell v2 enabled - AMSI downgrade path"
    del "%TEMP%\dz_psv2_hit.txt" 2>nul
)
rem An undetermined engine state was an unraised [SKIPPED]; it is a gap row.
if exist "%TEMP%\dz_psv2_gap.txt" (
    call :dz_finding WARNING 11 T1059.001 "PSv2 engine state NOT determined - an AMSI downgrade path may exist"
    del "%TEMP%\dz_psv2_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- Logging Policy --->> "%REPORT%"
echo  Command: powershell -Command "(Get-ItemProperty 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging).EnableScriptBlockLogging">> "%REPORT%"
del "%TEMP%\dz_sbl_hit.txt" 2>nul
del "%TEMP%\dz_sbl_gap.txt" 2>nul
del "%TEMP%\dz_sbl_state.txt" 2>nul
echo  Command: powershell -File tools\reg_policy_check.ps1 -Check ScriptBlockLogging>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\reg_policy_check.ps1" -Check ScriptBlockLogging>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\reg_policy_check.ps1 not found -- Script Block Logging check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 11 T1562.002 "Script Block Logging check NOT performed - tool missing"
)
call :dz_polval PsLogging 11 T1562.002 "PowerShell logging policy check"
if exist "%TEMP%\dz_sbl_hit.txt" (
    call :dz_finding WARNING 11 T1562.002 "PowerShell Script Block Logging not enabled"
    del "%TEMP%\dz_sbl_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sbl_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent value is not a gap.
    call :dz_finding WARNING 11 T1562.002 "Script Block Logging check NOT performed - the policy key could not be read"
    del "%TEMP%\dz_sbl_gap.txt" 2>nul
)
set "_SBST="
if exist "%TEMP%\dz_sbl_state.txt" set /p _SBST=<"%TEMP%\dz_sbl_state.txt"
del "%TEMP%\dz_sbl_state.txt" 2>nul
if defined _SBST if "!_SBST:~0,4!"=="sbl=" set "SBL_STATE=!_SBST!"
if not "!SBL_STATE:~0,4!"=="sbl=" if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    echo [WARNING] Script Block Logging check produced no verdict -- NOT performed: tools\reg_policy_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 11 T1562.002 "Script Block Logging check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Recent PS Command History --->> "%REPORT%"
echo  Command: powershell -File tools\account_files_check.ps1 -Check PsHistory>> "%REPORT%"
:: Every *_history.txt in this account's PSReadLine folder, read with -EA Stop.
:: It was `if not exist ConsoleHost_history.txt`: a denied file reads as not
:: there to `if exist`, and VS Code's and the ISE's histories were never read.
del "%TEMP%\dz_pshist_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\account_files_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\account_files_check.ps1" -Check PsHistory>> "%REPORT%" 2>&1
) else (
    echo [WARNING] PowerShell history check NOT performed -- tools\account_files_check.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING 11 T1059.001 "PowerShell history check NOT performed - tools\account_files_check.ps1 missing"
)
if exist "%TEMP%\dz_pshist_gap.txt" (
    call :dz_finding WARNING 11 T1059.001 "PowerShell history check NOT performed in full - a history file or its folder could not be read"
    del "%TEMP%\dz_pshist_gap.txt" 2>nul
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 11/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 11
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 11/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 11/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[12/18]%C_RESET% Checking credential and LSASS protection...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [12/18] CREDENTIAL PROTECTION AND LSASS HARDENING>> "%REPORT%"
echo  THREAT: Mimikatz, Pass-the-Hash, LSASS dump (T1003.001)>> "%REPORT%"
echo  MDDR 2023: Forest Blizzard (Russia), Peach Sandstorm (Iran), Jade>> "%REPORT%"
echo       Sleet (DPRK) used custom credential stealers. Forest Blizzard>> "%REPORT%"
echo       exploited CVE-2023-23397 to force NTLM auth without user click.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Credential Guard and Device Guard --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard">> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- LSASS PPL: SAFE=RunAsPPL 1 or 2, or WinInit Event 12 this boot --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v RunAsPPL>> "%REPORT%" 2>&1
echo  Command: powershell -File tools\lsa_protection_check.ps1   [measured once in Section 4: WinInit Event 12 this boot, then RunAsPPL]>> "%REPORT%"

echo.>> "%REPORT%"
echo --- WDigest: SAFE=UseLogonCredential=0 (1=plaintext in RAM) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest" /v UseLogonCredential>> "%REPORT%" 2>nul
if errorlevel 1 echo  No value returned by reg query. It is graded below, under Credential Protection State.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- NTLM Level: SAFE=LmCompatibilityLevel=5 (NTLMv2 only) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LmCompatibilityLevel>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LmCompatibilityLevel>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- LSA Security Packages (rogue DLL = credential implant) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Security Packages">> "%REPORT%"
echo     EXPECTED: kerberos msv1_0 schannel wdigest tspkg pku2u>> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Security Packages">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- LSA Notification Packages (expected: scecli only) --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Notification Packages">> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v "Notification Packages">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- LsaCfgFlags: 0=disabled, 1=UEFI lock, 2=no lock --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa" /v LsaCfgFlags>> "%REPORT%"
call :dz_polval LsaCfg 12 T1003.001 "Credential Guard setting check"

echo.>> "%REPORT%"
echo --- Full LSA Key --->> "%REPORT%"
echo  Command: reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa">> "%REPORT%"
reg query "HKLM\SYSTEM\CurrentControlSet\Control\Lsa">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Credential Protection State (evaluated) --->> "%REPORT%"
del "%TEMP%\dz_wdigest_hit.txt" 2>nul
del "%TEMP%\dz_lsa.txt" 2>nul
del "%TEMP%\dz_lsa_gap.txt" 2>nul
del "%TEMP%\dz_ntlm_hit.txt" 2>nul
del "%TEMP%\dz_wdigest_odd.txt" 2>nul
del "%TEMP%\dz_wdigest_gap.txt" 2>nul
del "%TEMP%\dz_ntlm_odd.txt" 2>nul
del "%TEMP%\dz_ntlm_gap.txt" 2>nul
del "%TEMP%\dz_cred_state.txt" 2>nul
echo  Command: powershell -File tools\cred_settings_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\cred_settings_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\cred_settings_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\cred_settings_check.ps1 not found -- WDigest and NTLM level checks NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "WDigest and NTLM level checks NOT performed - tool missing"
)
if exist "%TEMP%\dz_wdigest_hit.txt" (
    call :dz_finding CRITICAL 12 T1003.001 "WDigest enabled - plaintext credentials cached in RAM"
    del "%TEMP%\dz_wdigest_hit.txt" 2>nul
)
if exist "%TEMP%\dz_wdigest_odd.txt" (
    call :dz_finding WARNING 12 T1003.001 "WDigest UseLogonCredential is not a number - state unknown"
    del "%TEMP%\dz_wdigest_odd.txt" 2>nul
)
if exist "%TEMP%\dz_wdigest_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent value is not a gap.
    call :dz_finding WARNING 12 T1003.001 "WDigest check NOT performed - the WDigest key could not be read"
    del "%TEMP%\dz_wdigest_gap.txt" 2>nul
)
if exist "%SCRIPT_DIR%tools\lsa_protection_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\lsa_protection_check.ps1" -Mode Report>> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\lsa_protection_check.ps1 not found -- LSA Protection NOT evaluated.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "LSA Protection not evaluated - tools\lsa_protection_check.ps1 missing"
)
if exist "%TEMP%\dz_lsa.txt" (
    set "_LSASEV="
    set /p _LSASEV=<"%TEMP%\dz_lsa.txt"
    call :dz_finding !_LSASEV! 12 T1003.001 "LSASS PPL not enabled - LSASS memory dumpable"
    del "%TEMP%\dz_lsa.txt" 2>nul
)
if exist "%TEMP%\dz_lsa_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_lsa_gap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "LSA Protection state NOT determined - registry and boot event unreadable, or the measurement is missing"
    del "%TEMP%\dz_lsa_gap.txt" 2>nul
)
echo.>> "%REPORT%"
echo --- LSASS copies in the Security log (T1003.001: Event 4688, lsass.exe created by lsass.exe) --->> "%REPORT%"
echo  Command: powershell -File tools\lsass_copy_events.ps1>> "%REPORT%"
echo  Command: powershell -Command "Get-WinEvent -FilterHashtable @{LogName='Security';Id=4688} -MaxEvents 2000 -EA SilentlyContinue | Where-Object { $_.Properties[5].Value -like '*\lsass.exe' } | Select-Object TimeCreated, @{N='Created';E={$_.Properties[5].Value}}, @{N='By';E={$_.Properties[13].Value}}"   [the audit reads every 4688 record, not only the newest 2000]>> "%REPORT%"
echo  A copy of LSASS is a second process holding its memory; tools that dump credentials>> "%REPORT%"
echo  make one and read it instead of LSASS. It lives for seconds, so the Security log is>> "%REPORT%"
echo  where it is seen, if process creation is being audited.>> "%REPORT%"
del "%TEMP%\dz_lsacopy.txt" 2>nul
del "%TEMP%\dz_lsacopy_gap.txt" 2>nul
del "%TEMP%\dz_lsacopy_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\lsass_copy_events.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\lsass_copy_events.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\lsass_copy_events.ps1 not found -- LSASS copies in the Security log NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "LSASS copy history NOT checked - tools\lsass_copy_events.ps1 missing"
)
if exist "%TEMP%\dz_lsacopy.txt" (
    set "_LCSEV="
    set /p _LCSEV=<"%TEMP%\dz_lsacopy.txt"
    call :dz_finding !_LCSEV! 12 T1003.001 "LSASS created by itself or by an unexpected parent - Event 4688"
    del "%TEMP%\dz_lsacopy.txt" 2>nul
)
if exist "%TEMP%\dz_lsacopy_gap.txt" (
    rem A gap is its own row: the tool could not perform this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_lsacopy_gap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "LSASS copy history NOT checked - Security log unreadable"
    del "%TEMP%\dz_lsacopy_gap.txt" 2>nul
)
if exist "%TEMP%\dz_lsacopy_deferred.txt" (
    rem A standard-user token cannot read the Security log: a deferral, counted,
    rem never a ledger row.
    set "_LCDEF=0"
    set /p _LCDEF=<"%TEMP%\dz_lsacopy_deferred.txt"
    set /a DEFERRED_COUNT+=!_LCDEF!
    del "%TEMP%\dz_lsacopy_deferred.txt" 2>nul
)
echo.>> "%REPORT%"
echo --- Programs Defender caught reading LSASS memory, and settings that would dump it (T1003.001) --->> "%REPORT%"
echo  Command: powershell -File tools\lsass_dump_config.ps1>> "%REPORT%"
echo  Command: powershell -Command "Get-WinEvent -LogName 'Microsoft-Windows-Windows Defender/Operational' -MaxEvents 200 -EA SilentlyContinue | Where-Object { $_.Id -eq 1121 -or $_.Id -eq 1122 }">> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\SilentProcessExit\lsass.exe">> "%REPORT%"
echo  Defender's rule against reading LSASS memory raises no alert and no pop-up, so>> "%REPORT%"
echo  its own log is the only local record that something tried. And three registry>> "%REPORT%"
echo  settings can have Windows write LSASS's memory to a file, which would hold the>> "%REPORT%"
echo  credentials in it.>> "%REPORT%"
del "%TEMP%\dz_asrlsass.txt" 2>nul
del "%TEMP%\dz_asrlsass_gap.txt" 2>nul
del "%TEMP%\dz_asrlsass_exgap.txt" 2>nul
del "%TEMP%\dz_asrlsass_recgap.txt" 2>nul
del "%TEMP%\dz_asrlsass_modegap.txt" 2>nul
del "%TEMP%\dz_asrlsass_deferred.txt" 2>nul
rem The rule's mode was measured once, in Section 9. A second Get-MpPreference
rem here would be a second opinion, not a summary.
set "ASR_LSASS_MODE=ungraded"
if exist "%TEMP%\dz_asr_lsass_mode.txt" set /p ASR_LSASS_MODE=<"%TEMP%\dz_asr_lsass_mode.txt"
rem The value becomes part of a command line, so only the six words Section 9
rem writes are allowed through; anything else is treated as not graded. The
rem comparison uses !delayed! expansion: %percent% expansion happens while the
rem line is PARSED, so a double quote in the file would close the comparison's
rem quoting and run whatever followed it -- the value must be validated after
rem parsing, not before.
set "ASR_MODE_OK="
for %%m in (block audit warn off notconfigured ungraded) do if /i "!ASR_LSASS_MODE!"=="%%m" set "ASR_MODE_OK=1"
if not defined ASR_MODE_OK set "ASR_LSASS_MODE=ungraded"
rem Printed with the mode this machine is in, so a reader who pastes the line
rem sees their own state rather than a default that says nothing.
echo  Command: powershell -File tools\asr_lsass_events.ps1 -RuleMode %ASR_LSASS_MODE%>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\asr_lsass_events.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\asr_lsass_events.ps1" -RuleMode "%ASR_LSASS_MODE%">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\asr_lsass_events.ps1 not found -- Defender's record of LSASS reads NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "Defender LSASS-read records NOT checked - tools\asr_lsass_events.ps1 missing"
)
del "%TEMP%\dz_asr_lsass_mode.txt" 2>nul
if exist "%TEMP%\dz_asrlsass.txt" (
    set "_ARSEV="
    set /p _ARSEV=<"%TEMP%\dz_asrlsass.txt"
    call :dz_finding !_ARSEV! 12 T1003.001 "A program tried to read LSASS memory, or is excluded from the rule that would stop it"
    del "%TEMP%\dz_asrlsass.txt" 2>nul
)
if exist "%TEMP%\dz_asrlsass_gap.txt" (
    rem A gap is its own row: the tool could not perform this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_asrlsass_gap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "Defender LSASS-read records NOT checked - its log unreadable"
    del "%TEMP%\dz_asrlsass_gap.txt" 2>nul
)
if exist "%TEMP%\dz_asrlsass_exgap.txt" (
    rem Its own row, worded for its own cause: the per-rule exclusion list.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_asrlsass_exgap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "Defender LSASS-rule exclusions NOT checked - the exclusion list could not be read"
    del "%TEMP%\dz_asrlsass_exgap.txt" 2>nul
)
if exist "%TEMP%\dz_asrlsass_recgap.txt" (
    rem Its own row, worded for its own cause: records that could not be parsed.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_asrlsass_recgap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "Defender LSASS-read records NOT all checked - some records could not be read"
    del "%TEMP%\dz_asrlsass_recgap.txt" 2>nul
)
if exist "%TEMP%\dz_asrlsass_modegap.txt" (
    rem Its own row, worded for its own cause: a rule mode this check does not know.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_asrlsass_modegap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "Defender LSASS-read records NOT checked - the rule mode is not one this check knows"
    del "%TEMP%\dz_asrlsass_modegap.txt" 2>nul
)
if exist "%TEMP%\dz_asrlsass_deferred.txt" (
    rem A standard-user token may not read Defender's log or its settings: a
    rem deferral per refused source, counted,
    rem never a ledger row.
    set "_ARDEF=0"
    set /p _ARDEF=<"%TEMP%\dz_asrlsass_deferred.txt"
    set /a DEFERRED_COUNT+=!_ARDEF!
    del "%TEMP%\dz_asrlsass_deferred.txt" 2>nul
)
del "%TEMP%\dz_lsadump.txt" 2>nul
del "%TEMP%\dz_lsadump_gap.txt" 2>nul
del "%TEMP%\dz_lsadump_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\lsass_dump_config.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\lsass_dump_config.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\lsass_dump_config.ps1 not found -- LSASS dump settings NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "LSASS dump settings NOT checked - tools\lsass_dump_config.ps1 missing"
)
if exist "%TEMP%\dz_lsadump.txt" (
    set "_LDSEV="
    set /p _LDSEV=<"%TEMP%\dz_lsadump.txt"
    call :dz_finding !_LDSEV! 12 T1003.001 "LSASS is configured to have its memory dumped, or a dump of it is on disk"
    del "%TEMP%\dz_lsadump.txt" 2>nul
)
if exist "%TEMP%\dz_lsadump_gap.txt" (
    rem A gap is its own row: the tool could not perform this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_lsadump_gap.txt"
    call :dz_finding !_GAPSEV! 12 T1003.001 "LSASS dump settings or dump search NOT performed in full - a key or folder not read"
    del "%TEMP%\dz_lsadump_gap.txt" 2>nul
)
if exist "%TEMP%\dz_lsadump_deferred.txt" (
    rem A key, or a dump folder outside this account's profile, that this token
    rem cannot read: a deferral, counted, never a ledger row.
    set "_LDDEF=0"
    set /p _LDDEF=<"%TEMP%\dz_lsadump_deferred.txt"
    set /a DEFERRED_COUNT+=!_LDDEF!
    del "%TEMP%\dz_lsadump_deferred.txt" 2>nul
)
:: Carry the LSA Protection verdict to the dashboard (the DEFCORE_* idiom). The
:: tile used to read the registry AGAIN and graded an explicit RunAsPPL=0 as
:: CRIT while this section raised WARNING -- the intermittent standard-user
:: alarm of 2026-10-02/03. The verdict was measured once in Section 4 (the
:: boot event first, the registry second) and read by module_inspect there;
:: this is its last consumer, so the state file is deleted here.
set "PPL_STATE=ungraded"
set "LSA_LINE="
if exist "%TEMP%\dz_lsa_state.txt" set /p LSA_LINE=<"%TEMP%\dz_lsa_state.txt"
if defined LSA_LINE for /f "tokens=1 delims=|" %%a in ("%LSA_LINE%") do set "PPL_STATE=%%a"
del "%TEMP%\dz_lsa_state.txt" 2>nul
del "%TEMP%\dz_lsa_lines.txt" 2>nul
if exist "%TEMP%\dz_ntlm_hit.txt" (
    call :dz_finding WARNING 12 T1550.002 "NTLMv1/LM permitted - downgrade and relay exposure"
    del "%TEMP%\dz_ntlm_hit.txt" 2>nul
)
if exist "%TEMP%\dz_ntlm_odd.txt" (
    call :dz_finding WARNING 12 T1550.002 "LmCompatibilityLevel holds an unexpected value"
    del "%TEMP%\dz_ntlm_odd.txt" 2>nul
)
if exist "%TEMP%\dz_ntlm_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent value is not a gap.
    call :dz_finding WARNING 12 T1550.002 "NTLM level check NOT performed - the Lsa key could not be read"
    del "%TEMP%\dz_ntlm_gap.txt" 2>nul
)
set "_CRST="
if exist "%TEMP%\dz_cred_state.txt" set /p _CRST=<"%TEMP%\dz_cred_state.txt"
del "%TEMP%\dz_cred_state.txt" 2>nul
if defined _CRST if "!_CRST:~0,8!"=="wdigest=" set "CRED_STATE=!_CRST!"
if not "!CRED_STATE:~0,8!"=="wdigest=" if exist "%SCRIPT_DIR%tools\cred_settings_check.ps1" (
    echo [WARNING] WDigest and NTLM level checks produced no verdict -- NOT performed: tools\cred_settings_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 12 T1003.001 "WDigest and NTLM level checks produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 12/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 12
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 12/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 12/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[13/18]%C_RESET% Checking system hardening settings...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [13/18] SYSTEM HARDENING CONFIGURATION>> "%REPORT%"
echo  THREAT: UAC bypass, boot tamper, USB autorun, WSH abuse (T1548)>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- UAC Config --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA   [also /v ConsentPromptBehaviorAdmin and /v LocalAccountTokenFilterPolicy]>> "%REPORT%"
:: The raw values, for the reader. The verdict -- including a value that is
:: missing, and a key that could not be read -- comes from the evaluated
:: block below. This dump used to raise "value MISSING" whenever reg.exe
:: failed for any reason, and print [OK] for LocalAccountTokenFilterPolicy
:: the same way.
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v EnableLUA>> "%REPORT%" 2>nul
if errorlevel 1 echo  EnableLUA: no value returned by reg query. It is graded below, under UAC and Disk Encryption State.>> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v ConsentPromptBehaviorAdmin>> "%REPORT%" 2>nul
if errorlevel 1 echo  ConsentPromptBehaviorAdmin: no value returned by reg query. It is graded below, under UAC and Disk Encryption State.>> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" /v LocalAccountTokenFilterPolicy>> "%REPORT%" 2>nul
if errorlevel 1 echo  LocalAccountTokenFilterPolicy: no value returned by reg query. It is graded below, under UAC and Disk Encryption State.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- Secure Boot --->> "%REPORT%"
del "%TEMP%\dz_secboot_hit.txt" 2>nul
del "%TEMP%\dz_secboot_gap.txt" 2>nul
del "%TEMP%\dz_secboot_deferred.txt" 2>nul
del "%TEMP%\dz_secboot_state.txt" 2>nul
echo  Command: powershell -File tools\secure_boot_check.ps1   [Confirm-SecureBootUEFI when elevated; HKLM\SYSTEM\CurrentControlSet\Control\SecureBoot\State UEFISecureBootEnabled; the firmware type]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\secure_boot_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\secure_boot_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\secure_boot_check.ps1 not found -- Secure Boot check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1542.001 "Secure Boot check NOT performed - tool missing"
)
if exist "%TEMP%\dz_secboot_hit.txt" (
    call :dz_finding WARNING 13 T1542.001 "Secure Boot is disabled"
    del "%TEMP%\dz_secboot_hit.txt" 2>nul
)
if exist "%TEMP%\dz_secboot_gap.txt" (
    call :dz_finding WARNING 13 T1542.001 "Secure Boot check NOT performed - its state could not be read"
    del "%TEMP%\dz_secboot_gap.txt" 2>nul
)
if exist "%TEMP%\dz_secboot_deferred.txt" (
    set "_SBDEF=0"
    set /p _SBDEF=<"%TEMP%\dz_secboot_deferred.txt"
    set /a DEFERRED_COUNT+=!_SBDEF!
    del "%TEMP%\dz_secboot_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_secboot_state.txt" set /p _TS=<"%TEMP%\dz_secboot_state.txt"
del "%TEMP%\dz_secboot_state.txt" 2>nul
if defined _TS if "!_TS:~0,3!"=="sb=" set "SECBOOT_STATE=!_TS!"
if not "!SECBOOT_STATE:~0,3!"=="sb=" if exist "%SCRIPT_DIR%tools\secure_boot_check.ps1" (
    echo [WARNING] Secure Boot check produced no verdict -- NOT performed: tools\secure_boot_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 13 T1542.001 "Secure Boot check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- BitLocker --->> "%REPORT%"
echo  Command: powershell -Command "Get-BitLockerVolume">> "%REPORT%"
echo try{Get-BitLockerVolume ^| Select-Object MountPoint,EncryptionMethod,VolumeStatus,ProtectionStatus ^| Format-Table -AutoSize}catch{'BitLocker cmdlet unavailable on this edition.'} > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
manage-bde -status>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- UAC and Disk Encryption State (evaluated) --->> "%REPORT%"
del "%TEMP%\dz_uac_hit.txt" 2>nul
del "%TEMP%\dz_uacprompt_hit.txt" 2>nul
del "%TEMP%\dz_bitlocker_hit.txt" 2>nul
del "%TEMP%\dz_bitlocker_state.txt" 2>nul
del "%TEMP%\dz_uac_luamissing.txt" 2>nul
del "%TEMP%\dz_uac_cpbmissing.txt" 2>nul
del "%TEMP%\dz_uac_gap.txt" 2>nul
del "%TEMP%\dz_uac_state.txt" 2>nul
echo  Command: powershell -File tools\reg_policy_check.ps1 -Check Uac>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\reg_policy_check.ps1" -Check Uac>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\reg_policy_check.ps1 not found -- UAC check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1548.002 "UAC check NOT performed - tool missing"
)
echo try{$bl=Get-BitLockerVolume -MountPoint $env:SystemDrive -EA Stop;if($bl.ProtectionStatus -eq 'On'){'[OK] BitLocker ON for '+$env:SystemDrive+' ('+$bl.EncryptionMethod+').';Set-Content -LiteralPath "$env:TEMP\dz_bitlocker_state.txt" -Value on}else{'[WARNING] BitLocker OFF for '+$env:SystemDrive+' -- data readable if the drive is removed';Set-Content -LiteralPath "$env:TEMP\dz_bitlocker_hit.txt" -Value hit;Set-Content -LiteralPath "$env:TEMP\dz_bitlocker_state.txt" -Value off}}catch{'[SKIPPED] BitLocker status unavailable (edition or cmdlet missing).';Set-Content -LiteralPath "$env:TEMP\dz_bitlocker_state.txt" -Value unavailable} > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_uac_hit.txt" (
    call :dz_finding CRITICAL 13 T1548.002 "UAC disabled - processes auto-elevate silently"
    del "%TEMP%\dz_uac_hit.txt" 2>nul
)
if exist "%TEMP%\dz_uacprompt_hit.txt" (
    call :dz_finding WARNING 13 T1548.002 "UAC elevates without prompting"
    del "%TEMP%\dz_uacprompt_hit.txt" 2>nul
)
if exist "%TEMP%\dz_uac_luamissing.txt" (
    call :dz_finding WARNING 13 T1548.002 "EnableLUA value missing - UAC policy may have been tampered with"
    del "%TEMP%\dz_uac_luamissing.txt" 2>nul
)
if exist "%TEMP%\dz_uac_cpbmissing.txt" (
    call :dz_finding WARNING 13 T1548.002 "ConsentPromptBehaviorAdmin value missing - UAC policy may have been tampered with"
    del "%TEMP%\dz_uac_cpbmissing.txt" 2>nul
)
if exist "%TEMP%\dz_uac_gap.txt" (
    rem A gap is its own row: the key could not be read. An absent value is not a gap.
    call :dz_finding WARNING 13 T1548.002 "UAC check NOT performed - the Policies\System key could not be read or holds an undefined value"
    del "%TEMP%\dz_uac_gap.txt" 2>nul
)
set "_UAST="
if exist "%TEMP%\dz_uac_state.txt" set /p _UAST=<"%TEMP%\dz_uac_state.txt"
del "%TEMP%\dz_uac_state.txt" 2>nul
if defined _UAST if "!_UAST:~0,4!"=="uac=" set "UAC_STATE=!_UAST!"
if not "!UAC_STATE:~0,4!"=="uac=" if exist "%SCRIPT_DIR%tools\reg_policy_check.ps1" (
    echo [WARNING] UAC check produced no verdict -- NOT performed: tools\reg_policy_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 13 T1548.002 "UAC check produced no verdict - NOT performed"
)
if exist "%TEMP%\dz_bitlocker_hit.txt" (
    call :dz_finding WARNING 13 T1486 "System drive not encrypted with BitLocker"
    del "%TEMP%\dz_bitlocker_hit.txt" 2>nul
)
:: The dashboard tile states the verdict this block reached (on / off /
:: unavailable, or deferred on a standard-user token); it never queries
:: BitLocker a second time.
if exist "%TEMP%\dz_bitlocker_state.txt" set /p BITLOCKER_STATE=<"%TEMP%\dz_bitlocker_state.txt"
del "%TEMP%\dz_bitlocker_state.txt" 2>nul

echo.>> "%REPORT%"
echo --- Driver Signature Enforcement --->> "%REPORT%"
:: Asked of the RUNNING KERNEL (tools\code_integrity_check.ps1), not of
:: bcdedit's text: bcdedit prints its values in the system language and needs
:: administrator, so "findstr testsigning Yes" printed [OK] on every
:: non-English Windows and on any bcdedit that failed. The kernel's
:: code-integrity options are a number, and a standard user may read them.
echo  Command: powershell -File tools\code_integrity_check.ps1>> "%REPORT%"
set "CODEINT_STATE=ungraded"
del "%TEMP%\dz_codeint_crit.txt" 2>nul
del "%TEMP%\dz_codeint_testsign.txt" 2>nul
del "%TEMP%\dz_codeint_debug.txt" 2>nul
del "%TEMP%\dz_codeint_gap.txt" 2>nul
del "%TEMP%\dz_codeint_state.txt" 2>nul
del "%TEMP%\dz_codeint_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\code_integrity_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\code_integrity_check.ps1" -StateFile "%TEMP%\dz_codeint_state.txt">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\code_integrity_check.ps1 not found -- driver signature enforcement check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1553.006 "Driver signature enforcement check NOT performed - tool missing"
)
if exist "%TEMP%\dz_codeint_crit.txt" (
    call :dz_finding CRITICAL 13 T1553.006 "Kernel code integrity NOT enforced - unsigned kernel drivers can load"
    del "%TEMP%\dz_codeint_crit.txt" 2>nul
)
if exist "%TEMP%\dz_codeint_testsign.txt" (
    call :dz_finding WARNING 13 T1553.006 "testsigning enabled - unsigned kernel drivers can load"
    del "%TEMP%\dz_codeint_testsign.txt" 2>nul
)
if exist "%TEMP%\dz_codeint_debug.txt" (
    call :dz_finding WARNING 13 T1553.006 "Kernel debugger attached - code integrity may let unsigned kernel code load"
    del "%TEMP%\dz_codeint_debug.txt" 2>nul
)
if exist "%TEMP%\dz_codeint_gap.txt" (
    call :dz_finding WARNING 13 T1553.006 "Driver signature enforcement check NOT performed - the kernel did not report its code-integrity options"
    del "%TEMP%\dz_codeint_gap.txt" 2>nul
)
if exist "%TEMP%\dz_codeint_state.txt" set /p CODEINT_STATE=<"%TEMP%\dz_codeint_state.txt"
del "%TEMP%\dz_codeint_state.txt" 2>nul
if not exist "%TEMP%\dz_codeint_done.txt" if exist "%SCRIPT_DIR%tools\code_integrity_check.ps1" (
    echo [WARNING] Driver signature enforcement check produced no verdict -- NOT performed: tools\code_integrity_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 13 T1553.006 "Driver signature enforcement check produced no verdict - NOT performed"
)
del "%TEMP%\dz_codeint_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Who Judges Signatures for Windows ^(T1553.003^) --->> "%REPORT%"
:: One registry value decides which DLL answers "is this file signed?". Pointed
:: at the wrong function, every altered file reads as validly signed, in every
:: signature check of this audit too.
for %%m in (hit odd gap done) do del "%TEMP%\dz_sigprov_%%m.txt" 2>nul
echo  Command: powershell -File tools\sig_provider_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\sig_provider_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\sig_provider_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\sig_provider_check.ps1 not found -- signature-judge check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1553.003 "Signature-judge check NOT performed - tool missing"
)
if exist "%TEMP%\dz_sigprov_hit.txt" (
    call :dz_finding CRITICAL 13 T1553.003 "Windows asks the wrong code about signatures, accepts an altered file, or a DLL that judges signatures is not a genuine Windows file - no signature result on this PC can be relied on"
    del "%TEMP%\dz_sigprov_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sigprov_odd.txt" (
    call :dz_finding WARNING 13 T1553.003 "The code that judges signatures for Windows is not as on a clean Windows"
    del "%TEMP%\dz_sigprov_odd.txt" 2>nul
)
if exist "%TEMP%\dz_sigprov_gap.txt" (
    rem A gap is its own row, beside a hit or alone.
    call :dz_finding WARNING 13 T1553.003 "Signature-judge check NOT performed in full - a registration, a DLL or Windows signature catalogs could not be read, or the altered-file test could not be made"
    del "%TEMP%\dz_sigprov_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_sigprov_done.txt" if exist "%SCRIPT_DIR%tools\sig_provider_check.ps1" (
    echo [WARNING] Signature-judge check produced no verdict -- NOT performed: tools\sig_provider_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 13 T1553.003 "Signature-judge check produced no verdict - NOT performed"
)
del "%TEMP%\dz_sigprov_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Boot-Chain Configuration ^(config + known-bad indicators; NOT a firmware scan^) --->> "%REPORT%"
echo  Command: powershell -File tools\boot_chain_check.ps1>> "%REPORT%"
echo  Audits boot-loader integrity flags, Secure Boot setup mode / revocation list,>> "%REPORT%"
echo  and memory-integrity state ^(T1542^). A user-mode tool cannot scan firmware or>> "%REPORT%"
echo  trust it -- this checks whether the boot chain is CONFIGURED to resist a>> "%REPORT%"
echo  bootkit, not whether the firmware is clean.>> "%REPORT%"
del "%TEMP%\dz_bootchain.txt" 2>nul
del "%TEMP%\dz_bootchain_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\boot_chain_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\boot_chain_check.ps1" -CodeIntegrityState "%CODEINT_STATE%">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] Boot-chain check NOT performed -- tools\boot_chain_check.ps1 not found, so a boot-loader integrity flag turned off would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 13 T1542.003 "Boot-chain check NOT performed - tools\boot_chain_check.ps1 missing"
)
if exist "%TEMP%\dz_bootchain.txt" (
    set "_BCSEV="
    set /p _BCSEV=<"%TEMP%\dz_bootchain.txt"
    call :dz_finding !_BCSEV! 13 T1542.003 "Boot-chain configuration weakness - bootkit/rootkit enabler"
    del "%TEMP%\dz_bootchain.txt" 2>nul
)
if exist "%TEMP%\dz_bootchain_gap.txt" (
    call :dz_finding WARNING 13 T1542.003 "Boot-loader integrity flags NOT performed - the boot configuration could not be read"
    del "%TEMP%\dz_bootchain_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- System-File Integrity per Windows' own servicing log ^(CBS^) --->> "%REPORT%"
echo  Command: powershell -File tools\cbs_integrity_check.ps1>> "%REPORT%"
echo  Windows records every protected system binary whose bytes do not match the>> "%REPORT%"
echo  component store in %%WINDIR%%\Logs\CBS\CBS.log. This reads that first-party>> "%REPORT%"
echo  record ^(T1554^). A logged entry is HISTORY, so a file is only reported when>> "%REPORT%"
echo  it was never repaired AND still fails verification now.>> "%REPORT%"
del "%TEMP%\dz_cbs.txt" 2>nul
del "%TEMP%\dz_cbs_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\cbs_integrity_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\cbs_integrity_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] System-file integrity check NOT performed -- tools\cbs_integrity_check.ps1 not found, so a corrupt system binary Windows recorded would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 13 T1554 "System-file integrity check NOT performed - tools\cbs_integrity_check.ps1 missing"
)
if exist "%TEMP%\dz_cbs.txt" (
    set "_CBSSEV="
    set /p _CBSSEV=<"%TEMP%\dz_cbs.txt"
    call :dz_finding !_CBSSEV! 13 T1554 "Windows servicing recorded a corrupt system binary that was never repaired"
    del "%TEMP%\dz_cbs.txt" 2>nul
)
if exist "%TEMP%\dz_cbs_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_cbs_gap.txt"
    call :dz_finding !_GAPSEV! 13 T1554 "System-file integrity NOT checked in full - CBS log missing, unreadable or cut short by the time budget"
    del "%TEMP%\dz_cbs_gap.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- AutoRun/AutoPlay: SAFE=NoDriveTypeAutoRun=0xFF --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\Explorer" /v NoDriveTypeAutoRun   [also the HKCU twin]>> "%REPORT%"
call :dz_polval AutoRun 13 T1204.002 "AutoRun policy check"

echo.>> "%REPORT%"
echo --- Windows Script Host: SAFE=Enabled=0 --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows Script Host\Settings" /v Enabled>> "%REPORT%"
call :dz_polval Wsh 13 T1059 "Windows Script Host setting check"

echo.>> "%REPORT%"
echo --- Remote Registry: SAFE=STOPPED and Disabled --->> "%REPORT%"
echo  Command: sc query RemoteRegistry>> "%REPORT%"
sc query RemoteRegistry>> "%REPORT%" 2>&1
echo.>> "%REPORT%"

echo --- Accessibility Binary Integrity (T1546.008 - Linen/Violet Typhoon) --->> "%REPORT%"
echo THREAT: Attackers replace or IFEO-hijack accessibility binaries activated at the login>> "%REPORT%"
echo screen (sethc.exe, utilman.exe etc.) to get a SYSTEM cmd prompt with no credentials.>> "%REPORT%"
echo Works via WinRE file swap (BitLocker stops this) or IFEO registry Debugger value.>> "%REPORT%"
echo MITRE ATT^&CK: T1546.008 ^| Nation-state: Linen Typhoon, Violet Typhoon (MSTIC 2025)>> "%REPORT%"
echo.>> "%REPORT%"
echo --- [T1546.008] IFEO Debugger Hijack on Accessibility Binaries --->> "%REPORT%"
del "%TEMP%\dz_accifeo_hit.txt" 2>nul
del "%TEMP%\dz_accifeo_gap.txt" 2>nul
del "%TEMP%\dz_accifeo_state.txt" 2>nul
echo  Command: powershell -File tools\accessibility_backdoor_check.ps1 -Part Ifeo>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" -Part Ifeo>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\accessibility_backdoor_check.ps1 not found -- accessibility IFEO check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1546.008 "Accessibility IFEO check NOT performed - tool missing"
)
if exist "%TEMP%\dz_accifeo_hit.txt" (
    call :dz_finding CRITICAL 13 T1546.008 "IFEO Debugger hijack on an accessibility binary - SYSTEM login-screen backdoor"
    del "%TEMP%\dz_accifeo_hit.txt" 2>nul
)
if exist "%TEMP%\dz_accifeo_gap.txt" (
    rem A gap is its own row, beside a hit or alone: a Debugger there would go unseen.
    call :dz_finding WARNING 13 T1546.008 "Accessibility IFEO check NOT performed - a registry key could not be read"
    del "%TEMP%\dz_accifeo_gap.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_accifeo_state.txt" set /p _TS=<"%TEMP%\dz_accifeo_state.txt"
del "%TEMP%\dz_accifeo_state.txt" 2>nul
if defined _TS if "!_TS:~0,5!"=="ifeo=" set "ACCIFEO_STATE=!_TS!"
if not "!ACCIFEO_STATE:~0,5!"=="ifeo=" if exist "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" (
    echo [WARNING] Accessibility IFEO check produced no verdict -- NOT performed: tools\accessibility_backdoor_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 13 T1546.008 "Accessibility IFEO check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- [T1546.008] Accessibility Binary File Signature Check --->> "%REPORT%"
echo [INFO] The accessibility binaries themselves are graded once, in Section 17 (tools\accessibility_backdoor_check.ps1 -Part Binaries).>> "%REPORT%"

echo.>> "%REPORT%"
echo --- [T1546.008] Sticky Keys Shortcut Status --->> "%REPORT%"
del "%TEMP%\dz_sticky_hit.txt" 2>nul
del "%TEMP%\dz_sticky_gap.txt" 2>nul
del "%TEMP%\dz_sticky_deferred.txt" 2>nul
del "%TEMP%\dz_sticky_state.txt" 2>nul
echo  Command: powershell -File tools\sticky_keys_check.ps1   [the logon screen: HKEY_USERS\.DEFAULT\Control Panel\Accessibility\StickyKeys Flags; this account: HKCU]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\sticky_keys_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\sticky_keys_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\sticky_keys_check.ps1 not found -- Sticky Keys check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1546.008 "Sticky Keys check NOT performed - tool missing"
)
if exist "%TEMP%\dz_sticky_hit.txt" (
    call :dz_finding WARNING 13 T1546.008 "Sticky Keys shortcut enabled - Shift x5 triggers sethc.exe at the logon screen"
    del "%TEMP%\dz_sticky_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sticky_gap.txt" (
    call :dz_finding WARNING 13 T1546.008 "Sticky Keys check NOT performed - the logon screen setting could not be read"
    del "%TEMP%\dz_sticky_gap.txt" 2>nul
)
if exist "%TEMP%\dz_sticky_deferred.txt" (
    set "_SKDEF=0"
    set /p _SKDEF=<"%TEMP%\dz_sticky_deferred.txt"
    set /a DEFERRED_COUNT+=!_SKDEF!
    del "%TEMP%\dz_sticky_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_sticky_state.txt" set /p _TS=<"%TEMP%\dz_sticky_state.txt"
del "%TEMP%\dz_sticky_state.txt" 2>nul
if defined _TS if "!_TS:~0,7!"=="sticky=" set "STICKY_STATE=!_TS!"
if not "!STICKY_STATE:~0,7!"=="sticky=" if exist "%SCRIPT_DIR%tools\sticky_keys_check.ps1" (
    echo [WARNING] Sticky Keys check produced no verdict -- NOT performed: tools\sticky_keys_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 13 T1546.008 "Sticky Keys check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

echo --- Office Macro Policy (T1204.002 - malicious macro documents) --->> "%REPORT%"
echo THREAT: VBA macros in phishing attachments remain a top initial-access vector.>> "%REPORT%"
echo Since 2022 Microsoft blocks internet-sourced macros by default -- verify nothing>> "%REPORT%"
echo has weakened that, and that VBAWarnings is not set to enable-all.>> "%REPORT%"
del "%TEMP%\dz_macro_hit.txt" 2>nul
del "%TEMP%\dz_macro_gap.txt" 2>nul
del "%TEMP%\dz_macro_done.txt" 2>nul
del "%TEMP%\dz_macro_deferred.txt" 2>nul
echo  Command: powershell -File tools\office_macro_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\office_macro_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\office_macro_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\office_macro_check.ps1 not found -- Office macro policy check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1204.002 "Office macro policy check NOT performed - tool missing"
)
if exist "%TEMP%\dz_macro_hit.txt" (
    call :dz_finding WARNING 13 T1204.002 "Office macro protection weakened"
    del "%TEMP%\dz_macro_hit.txt" 2>nul
)
if exist "%TEMP%\dz_macro_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 13 T1204.002 "Office macro policy check NOT performed - Office settings could not be read"
    del "%TEMP%\dz_macro_gap.txt" 2>nul
)
if exist "%TEMP%\dz_macro_deferred.txt" (
    rem Another signed-in account's registry, refused to a standard-user token.
    set "_MCDEF=0"
    set /p _MCDEF=<"%TEMP%\dz_macro_deferred.txt"
    set /a DEFERRED_COUNT+=!_MCDEF!
    del "%TEMP%\dz_macro_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_macro_done.txt" if exist "%SCRIPT_DIR%tools\office_macro_check.ps1" (
    echo [WARNING] Office macro policy check produced no verdict -- NOT performed: tools\office_macro_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 13 T1204.002 "Office macro policy check produced no verdict - NOT performed"
)
del "%TEMP%\dz_macro_done.txt" 2>nul

echo --- Office Trusted Locations and Trusted Documents (T1204.002) --->> "%REPORT%"
echo THREAT: Office runs every macro in a Trusted Location with no prompt, skipping the block>> "%REPORT%"
echo on macros from the internet. A Trusted Documents record shows a document whose macros were enabled.>> "%REPORT%"
del "%TEMP%\dz_trustloc_hit.txt" 2>nul
del "%TEMP%\dz_trustdoc_hit.txt" 2>nul
del "%TEMP%\dz_trustloc_gap.txt" 2>nul
del "%TEMP%\dz_trustloc_done.txt" 2>nul
del "%TEMP%\dz_trustloc_deferred.txt" 2>nul
echo  Command: powershell -File tools\office_macro_check.ps1 -Part Trust>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\office_macro_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\office_macro_check.ps1" -Part Trust>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\office_macro_check.ps1 not found -- Office Trusted Locations check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 13 T1204.002 "Office Trusted Locations check NOT performed - tool missing"
)
if exist "%TEMP%\dz_trustloc_hit.txt" (
    call :dz_finding WARNING 13 T1204.002 "Office Trusted Location outside Office's defaults"
    del "%TEMP%\dz_trustloc_hit.txt" 2>nul
)
if exist "%TEMP%\dz_trustdoc_hit.txt" (
    call :dz_finding WARNING 13 T1204.002 "Macros enabled in a downloaded or attached document"
    del "%TEMP%\dz_trustdoc_hit.txt" 2>nul
)
if exist "%TEMP%\dz_trustloc_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 13 T1204.002 "Office Trusted Locations check NOT performed - Office settings could not be read"
    del "%TEMP%\dz_trustloc_gap.txt" 2>nul
)
if exist "%TEMP%\dz_trustloc_deferred.txt" (
    rem Another signed-in account's registry, refused to a standard-user token.
    set "_TLDEF=0"
    set /p _TLDEF=<"%TEMP%\dz_trustloc_deferred.txt"
    set /a DEFERRED_COUNT+=!_TLDEF!
    del "%TEMP%\dz_trustloc_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_trustloc_done.txt" if exist "%SCRIPT_DIR%tools\office_macro_check.ps1" (
    echo [WARNING] Office Trusted Locations check produced no verdict -- NOT performed: tools\office_macro_check.ps1 -Part Trust did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 13 T1204.002 "Office Trusted Locations check produced no verdict - NOT performed"
)
del "%TEMP%\dz_trustloc_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Mark-of-the-Web Preservation: SAFE=SaveZoneInformation absent or 0x2 --->> "%REPORT%"
echo  Command: reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\Policies\Attachments" /v SaveZoneInformation   [also the HKLM\SOFTWARE twin]>> "%REPORT%"
call :dz_polval MotW 13 T1553.005 "Mark-of-the-Web check"
if exist "%TEMP%\dz_polval_hit.txt" call :dz_finding WARNING 13 T1553.005 "Mark-of-the-Web not recorded on downloads - SmartScreen and Office macro blocking are blinded"
del "%TEMP%\dz_polval_hit.txt" 2>nul

echo.>> "%REPORT%"
echo --- SmartScreen for Files: SAFE=Warn or RequireAdmin --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Explorer" /v SmartScreenEnabled   [also HKLM\SOFTWARE\Policies\Microsoft\Windows\System /v EnableSmartScreen]>> "%REPORT%"
call :dz_polval SmartScreen 13 T1562.001 "SmartScreen check"
if exist "%TEMP%\dz_polval_hit.txt" call :dz_finding WARNING 13 T1562.001 "SmartScreen is off - downloaded-file reputation checks disabled"
del "%TEMP%\dz_polval_hit.txt" 2>nul
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 13/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 13
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 13/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 13/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[14/18]%C_RESET% Scanning file system for suspicious files...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [14/18] SUSPICIOUS FILES AND FILE SYSTEM ANOMALIES>> "%REPORT%"
echo  THREAT: Dropper staging, ADS hiding, System32 tampering (T1564)>> "%REPORT%"
echo  MDDR 2023: Iranian BellaCiao staged in Temp/AppData.>> "%REPORT%"
echo       Midnight Blizzard used HTML smuggling (large .html attachments).>> "%REPORT%"
echo       DPRK Ruby Sleet signed malware with stolen legitimate cert.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Executables in User Temp (newest first) --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_exetemp_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check TempExe>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check TempExe>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- User TEMP program listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "User TEMP program listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_exetemp_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1105 "User TEMP program listing NOT performed in full - the temporary folder or part of it could not be read, or the time budget ran out"
    del "%TEMP%\dz_exetemp_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_exetemp_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] User TEMP program listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "User TEMP program listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_exetemp_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Executables in System Temp (C:\Windows\Temp and SystemTemp, newest first) --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_exesystemp_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check SysTempExe>> "%REPORT%"
echo  Catches SYSTEM-context staging, such as a payload dropped after privilege escalation.>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check SysTempExe>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- System TEMP program listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "System TEMP program listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_exesystemp_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1105 "System TEMP program listing NOT performed in full - a system temporary folder or part of it could not be read, or the time budget ran out"
    del "%TEMP%\dz_exesystemp_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_exesystemp_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] System TEMP program listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "System TEMP program listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_exesystemp_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- HTML Smuggling: Large HTML/HTA in Downloads (Midnight Blizzard) --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_htmldl_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check DownloadsHtml>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check DownloadsHtml>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Downloads HTML/HTA listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1027.006 "Downloads HTML/HTA listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_htmldl_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1027.006 "Downloads HTML/HTA listing NOT performed in full - the Downloads folder or files in it could not be read, or the time budget ran out"
    del "%TEMP%\dz_htmldl_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_htmldl_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Downloads HTML/HTA listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1027.006 "Downloads HTML/HTA listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_htmldl_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Executables in Downloads --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_exedl_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check DownloadsExe>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check DownloadsExe>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Downloads program listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1204.002 "Downloads program listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_exedl_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1204.002 "Downloads program listing NOT performed in full - the Downloads folder or part of it could not be read, or the time budget ran out"
    del "%TEMP%\dz_exedl_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_exedl_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Downloads program listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1204.002 "Downloads program listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_exedl_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Executables in AppData --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_exeappdata_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check AppDataExe>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check AppDataExe>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- AppData program listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "AppData program listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_exeappdata_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1105 "AppData program listing NOT performed in full - the roaming AppData folder or part of it could not be read, or the time budget ran out"
    del "%TEMP%\dz_exeappdata_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_exeappdata_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] AppData program listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1105 "AppData program listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_exeappdata_done.txt" 2>nul

:: --- Archives made on this machine, in its staging folders (T1560) ---
echo.>> "%REPORT%"
echo --- Archives made on this machine, in its staging folders ^(T1560^) --->> "%REPORT%"
echo  Before data leaves a machine it is packed. An archive a browser downloaded>> "%REPORT%"
echo  carries the Mark of the Web; one that rar.exe or 7z.exe wrote here never does.>> "%REPORT%"
echo  So an archive with no mark that is password-protected, split into volumes,>> "%REPORT%"
echo  or packs credential files is the shape that precedes exfiltration.>> "%REPORT%"
echo  Command: powershell -Command "Get-ChildItem -Path $env:TEMP,(Join-Path $env:USERPROFILE Downloads),C:\Users\Public,(Join-Path $env:windir Temp),C:\ProgramData -Recurse -Depth 2 -Include *.rar,*.7z,*.zip,*.z01,*.001,*.cab -Force -ErrorAction SilentlyContinue | Select-Object FullName,Length,LastWriteTime"   [lists candidates by name; the check also reads each file's header and download mark, finds renamed archives by signature, and covers every profile and recycle bin]>> "%REPORT%"
del "%TEMP%\dz_archstage.txt" 2>nul
del "%TEMP%\dz_archstage_gap.txt" 2>nul
del "%TEMP%\dz_archstage_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\archive_staging.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\archive_staging.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] tools\archive_staging.ps1 not found -- archives in the staging folders NOT checked.>> "%REPORT%"
    call :dz_finding WARNING 14 T1560 "Archive staging check NOT performed - tool missing"
)
if exist "%TEMP%\dz_archstage.txt" (
    set "_ASSEV="
    set /p _ASSEV=<"%TEMP%\dz_archstage.txt"
    call :dz_finding !_ASSEV! 14 T1560 "Archive made on this machine in a staging folder is password-protected, split into volumes, or packs credential files - collected data packed to leave"
    del "%TEMP%\dz_archstage.txt" 2>nul
)
if exist "%TEMP%\dz_archstage_gap.txt" (
    rem A gap is its own row: a staging folder an administrator could not list.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_archstage_gap.txt"
    call :dz_finding !_GAPSEV! 14 T1560 "Archive staging check NOT performed or partial - a staging folder could not be listed"
    del "%TEMP%\dz_archstage_gap.txt" 2>nul
)
if exist "%TEMP%\dz_archstage_deferred.txt" (
    rem A standard-user token cannot open other profiles, the system temp
    rem folder or another user's recycle bin: a deferral, counted, never a
    rem ledger row.
    set "_ASDEF=0"
    set /p _ASDEF=<"%TEMP%\dz_archstage_deferred.txt"
    set /a DEFERRED_COUNT+=!_ASDEF!
    del "%TEMP%\dz_archstage_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- NTFS Alternate Data Streams in Temp --->> "%REPORT%"
rem The tag was '[ADS FOUND]', which is not a severity, so this check could reach
rem neither the ledger nor the findings lint -- and Section 14 had no marker and
rem no :dz_finding anywhere, meaning :dz_section_clean 14 could only ever return
rem CLEAN. The section printed alternate-data-stream hits and then declared
rem itself free of issues. It is a real hiding technique (T1564.004), so it is
rem tagged and routed like every other finding.
del "%TEMP%\dz_ads_done.txt" 2>nul
del "%TEMP%\dz_ads_hit.txt" 2>nul
del "%TEMP%\dz_ads_gap.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check TempAds>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check TempAds>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Alternate-data-stream check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1564.004 "Alternate-data-stream check NOT performed - tool missing"
)
if exist "%TEMP%\dz_ads_hit.txt" (
    call :dz_finding WARNING 14 T1564.004 "Alternate data stream in TEMP - content hidden from ordinary file listings"
    del "%TEMP%\dz_ads_hit.txt" 2>nul
)
if exist "%TEMP%\dz_ads_gap.txt" (
    rem A gap is its own row, beside a hit or alone: part of the tree was not examined.
    call :dz_finding WARNING 14 T1564.004 "Alternate-data-stream check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_ads_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_ads_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Alternate-data-stream check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1564.004 "Alternate-data-stream check produced no verdict - NOT performed"
)
del "%TEMP%\dz_ads_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- System32 Programs With a Written or Created Date in the Last 14 Days --->> "%REPORT%"
for %%m in (done gap) do del "%TEMP%\dz_sys32new_%%m.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check Sys32New>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check Sys32New>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- System32 recent-program listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1036 "System32 recent-program listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_sys32new_gap.txt" (
    rem A listing raises nothing for what it lists, but a folder it could not read is a gap.
    call :dz_finding WARNING 14 T1036 "System32 recent-program listing NOT performed in full - the System32 folder could not be read, or the time budget ran out"
    del "%TEMP%\dz_sys32new_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_sys32new_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] System32 recent-program listing produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1036 "System32 recent-program listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_sys32new_done.txt" 2>nul
echo.>> "%REPORT%"

echo --- Shells and Script Runners Under Another Name (System32, SysWOW64) --->> "%REPORT%"
:: cmd.exe copied over another program keeps its valid Microsoft signature, so
:: each program is known by the name it was built under. The programs the
:: sign-in screen starts are graded in Section 17.
for %%m in (hit odd gap deferred done) do del "%TEMP%\dz_sysswap_%%m.txt" 2>nul
echo  Command: powershell -File tools\system_swap_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\system_swap_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\system_swap_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\system_swap_check.ps1 not found -- Swapped-program check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1036 "Swapped-program check NOT performed - tool missing"
)
if exist "%TEMP%\dz_sysswap_hit.txt" (
    call :dz_finding CRITICAL 14 T1036 "A shell or script runner is in a Windows system folder under another name"
    del "%TEMP%\dz_sysswap_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sysswap_odd.txt" (
    call :dz_finding WARNING 14 T1036 "A program in a Windows system folder is a link to another place, hides behind a name ending in a space or dot, or says it is a shell and is not Microsoft's"
    del "%TEMP%\dz_sysswap_odd.txt" 2>nul
)
if exist "%TEMP%\dz_sysswap_gap.txt" (
    rem A gap is its own row, beside a hit or alone.
    call :dz_finding WARNING 14 T1036 "Swapped-program check NOT performed in full - a system folder or program could not be read, or the time budget ran out"
    del "%TEMP%\dz_sysswap_gap.txt" 2>nul
)
if exist "%TEMP%\dz_sysswap_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_sysswap_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_sysswap_done.txt" if exist "%SCRIPT_DIR%tools\system_swap_check.ps1" (
    echo [WARNING] Swapped-program check produced no verdict -- NOT performed: tools\system_swap_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1036 "Swapped-program check produced no verdict - NOT performed"
)
del "%TEMP%\dz_sysswap_done.txt" 2>nul
echo.>> "%REPORT%"

echo --- Programs That Are Not Windows' Own Files (System32, SysWOW64) --->> "%REPORT%"
:: A program altered in place, or another file under a Windows program's name,
:: loses Windows' own signature, whatever name it says it was built under.
for %%m in (hit odd gap deferred done) do del "%TEMP%\dz_syssig_%%m.txt" 2>nul
echo  Command: powershell -File tools\system_sig_check.ps1>> "%REPORT%"
echo          Checking the signature of every program in System32 (a minute or two)...
if exist "%SCRIPT_DIR%tools\system_sig_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\system_sig_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\system_sig_check.ps1 not found -- System program signature check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 14 T1554 "System program signature check NOT performed - tool missing"
)
if exist "%TEMP%\dz_syssig_hit.txt" (
    call :dz_finding CRITICAL 14 T1554 "A program in a Windows system folder is not the file Windows put there"
    del "%TEMP%\dz_syssig_hit.txt" 2>nul
)
if exist "%TEMP%\dz_syssig_odd.txt" (
    call :dz_finding WARNING 14 T1554 "A program in a Windows system folder is unsigned, altered, or not signed as a program there should be"
    del "%TEMP%\dz_syssig_odd.txt" 2>nul
)
if exist "%TEMP%\dz_syssig_gap.txt" (
    rem A gap is its own row, beside a hit or alone.
    call :dz_finding WARNING 14 T1554 "System program signature check NOT performed in full - a system folder or signature could not be read, or the time budget ran out"
    del "%TEMP%\dz_syssig_gap.txt" 2>nul
)
if exist "%TEMP%\dz_syssig_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_syssig_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_syssig_done.txt" if exist "%SCRIPT_DIR%tools\system_sig_check.ps1" (
    echo [WARNING] System program signature check produced no verdict -- NOT performed: tools\system_sig_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 14 T1554 "System program signature check produced no verdict - NOT performed"
)
del "%TEMP%\dz_syssig_done.txt" 2>nul
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 14/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 14
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 14/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 14/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[15/18]%C_RESET% Auditing installed software and drivers...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [15/18] INSTALLED SOFTWARE AND DRIVER AUDIT>> "%REPORT%"
echo  THREAT: Trojanized software, rogue kernel drivers (T1195, T1014)>> "%REPORT%"
echo  MDDR 2023: North Korean Citrine Sleet: 3CX supply chain attack.>> "%REPORT%"
echo       Ruby Sleet: signed malware with stolen IT security certificate.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Installed Programs (64-bit) --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s ^| findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%"
reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s | findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%" 2>&1
echo  [INFO] Software inventory for supply chain analysis.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- Installed Programs (32-bit) --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall" /s ^| findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%"
reg query "HKLM\SOFTWARE\Wow6432Node\Microsoft\Windows\CurrentVersion\Uninstall" /s | findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%" 2>&1
echo  [INFO] 32-bit software inventory.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- Per-User Installed Programs --->> "%REPORT%"
echo  Command: reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s ^| findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%"
reg query "HKCU\SOFTWARE\Microsoft\Windows\CurrentVersion\Uninstall" /s | findstr /c:"DisplayName" /c:"DisplayVersion" /c:"InstallDate">> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Running Kernel Drivers --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_SystemDriver">> "%REPORT%"
echo Get-CimInstance Win32_SystemDriver ^| Where-Object {$_.Started -eq $true} ^| Select-Object Name,State,PathName ^| Sort-Object Name ^| Format-Table -AutoSize > "%PSRUN%"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
echo  [INFO] Kernel driver inventory. Unsigned or unexpected drivers = high risk.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- Driver Signature Log (run sigverif.exe as admin to generate) --->> "%REPORT%"
echo  Command: type "%SystemRoot%\System32\sigverif.txt">> "%REPORT%"
if not exist "%SystemRoot%\System32\sigverif.txt" goto :nosigtxt
type "%SystemRoot%\System32\sigverif.txt">> "%REPORT%" 2>&1
goto :sigtxtdone
:nosigtxt
echo [INFO] sigverif.txt not found. Run: sigverif.exe as admin.>> "%REPORT%"
:sigtxtdone
echo.>> "%REPORT%"

echo --- Browser Extensions (T1176 - cred theft / session hijack via add-ons) --->> "%REPORT%"
echo  Command: powershell -File tools\browser_extensions.ps1  [Chrome/Edge/Brave/Vivaldi/Firefox]>> "%REPORT%"
echo  Inventories installed extensions; flags sideloaded/dev-mode, malware-favored>> "%REPORT%"
echo  permissions, and policy force-installs. A profile or policy key it cannot read is raised as NOT performed.>> "%REPORT%"
del "%TEMP%\dz_browserext_hit.txt" 2>nul
del "%TEMP%\dz_browserext_gap.txt" 2>nul
del "%TEMP%\dz_browserext_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\browser_extensions.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\browser_extensions.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] Browser extension check NOT performed -- tools\browser_extensions.ps1 not found, so a malicious or force-installed extension would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 15 T1176 "Browser extension check NOT performed - tools\browser_extensions.ps1 missing"
)
if not exist "%TEMP%\dz_browserext_done.txt" if exist "%SCRIPT_DIR%tools\browser_extensions.ps1" (
    echo [WARNING] Browser extension check produced no verdict -- NOT performed: tools\browser_extensions.ps1 ran but did not finish.>> "%REPORT%"
    call :dz_finding WARNING 15 T1176 "Browser extension check produced no verdict - NOT performed"
)
del "%TEMP%\dz_browserext_done.txt" 2>nul
if exist "%TEMP%\dz_browserext_hit.txt" (
    call :dz_finding WARNING 15 T1176 "Suspicious browser extension flagged"
    del "%TEMP%\dz_browserext_hit.txt" 2>nul
)
rem A profile, file or policy key that is there and could not be read: its
rem own row, beside a finding or alone.
if exist "%TEMP%\dz_browserext_gap.txt" (
    call :dz_finding WARNING 15 T1176 "Browser extension check NOT performed in full - a profile or policy key could not be read"
    del "%TEMP%\dz_browserext_gap.txt" 2>nul
)
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 15/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 15
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 15/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 15/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[16/18]%C_RESET% Pulling Windows Event Log anomalies...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [16/18] WINDOWS EVENT LOG ANOMALIES>> "%REPORT%"
echo  THREAT: Log wiping, brute force, privilege escalation (T1070.001)>> "%REPORT%"
echo  MDDR 2023: 1102 = logs cleared (attacker cover-up). Russian actors>> "%REPORT%"
echo       password-sprayed at scale (Event 4625 spikes). DPRK/Iran>> "%REPORT%"
echo       cleared logs after destructive operations.>> "%REPORT%"
echo  IF EVENT 1102 EXISTS AND YOU DID NOT CLEAR IT = ACTIVE BREACH, unless>> "%REPORT%"
echo       the check below grades it as made while a Windows image was prepared.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo --- Log Cleared (1102=Security cleared, 104=System cleared) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102)]]" /c:10 /rd:true /f:text>> "%REPORT%"
wevtutil qe Security /q:"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=1102)]]" /c:10 /rd:true /f:text>> "%REPORT%" 2>&1
wevtutil qe System /q:"*[System[Provider[@Name='Microsoft-Windows-Eventlog'] and (EventID=104)]]" /c:10 /rd:true /f:text>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- New Account Created - Event 4720 --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4720)]]" /c:10 /rd:true /f:text>> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4720)]]" /c:10 /rd:true /f:text>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Added to Administrators - Event 4732 --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4732)]]" /c:10 /rd:true /f:text>> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4732)]]" /c:10 /rd:true /f:text>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo.>> "%REPORT%"
echo --- Event-Log Gaps ^(records missing with NO clear event^) --->> "%REPORT%"
echo  Command: powershell -File tools\log_gap_check.ps1>> "%REPORT%"
echo  1102 only fires when the WHOLE log is cleared. Removing individual records,>> "%REPORT%"
echo  or shrinking a log so ordinary activity rolls it over, leaves no event at>> "%REPORT%"
echo  all -- and every event-based check above then reads a truncated log and>> "%REPORT%"
echo  reports clean. This asks whether each log's own record numbering adds up.>> "%REPORT%"
del "%TEMP%\dz_loggap.txt" 2>nul
del "%TEMP%\dz_loggap_gap.txt" 2>nul
del "%TEMP%\dz_loggap_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\log_gap_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\log_gap_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] Event-log gap check NOT performed -- tools\log_gap_check.ps1 not found, so event-log records deleted without a clear event would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 16 T1070.001 "Event-log gap check NOT performed - tools\log_gap_check.ps1 missing"
)
if exist "%TEMP%\dz_loggap.txt" (
    set "_LGSEV="
    set /p _LGSEV=<"%TEMP%\dz_loggap.txt"
    call :dz_finding !_LGSEV! 16 T1070.001 "Event-log records missing with no clear event, or retention set to self-erase"
    del "%TEMP%\dz_loggap.txt" 2>nul
)
if exist "%TEMP%\dz_loggap_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_loggap_gap.txt"
    call :dz_finding !_GAPSEV! 16 T1070.001 "Event-log gap check NOT performed for one or more logs"
    del "%TEMP%\dz_loggap_gap.txt" 2>nul
)
if exist "%TEMP%\dz_loggap_deferred.txt" (
    rem The tool DEFERRED a check this token cannot perform. Counted as
    rem deferred, never raised: a deferral is not a finding, and the first
    rem standard-user field run put one in the ledger with nothing printed.
    set "_LGDEF=0"
    set /p _LGDEF=<"%TEMP%\dz_loggap_deferred.txt"
    set /a DEFERRED_COUNT+=!_LGDEF!
    del "%TEMP%\dz_loggap_deferred.txt" 2>nul
)

echo --- Log Tampering and Account Changes (evaluated) --->> "%REPORT%"
del "%TEMP%\dz_ev4720_hit.txt" 2>nul
del "%TEMP%\dz_ev4732_hit.txt" 2>nul
:: Security 1102 / System 104: graded by tools\log_clear_check.ps1, which
:: reads the computer name each record was written under -- a clear made
:: before the PC took its current name is image preparation, not this
:: machine's own history (WIN11-02, 2026-10-24).
del "%TEMP%\dz_logclear.txt" 2>nul
del "%TEMP%\dz_logclear104.txt" 2>nul
del "%TEMP%\dz_logclear_gap.txt" 2>nul
del "%TEMP%\dz_logclear104_gap.txt" 2>nul
del "%TEMP%\dz_logclear_deferred.txt" 2>nul
del "%TEMP%\dz_logclear_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\log_clear_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\log_clear_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\log_clear_check.ps1 not found -- event-log clear check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 16 T1070.001 "Event-log clear check NOT performed - tool missing"
)
del "%TEMP%\dz_acctev4720_gap.txt" 2>nul
del "%TEMP%\dz_acctev4732_gap.txt" 2>nul
del "%TEMP%\dz_acctev_deferred.txt" 2>nul
del "%TEMP%\dz_acctev_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\account_events_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\account_events_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\account_events_check.ps1 not found -- new-account and privileged-group checks NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 16 T1136.001 "Account-event checks NOT performed - tool missing"
)
echo.>> "%REPORT%"
echo --- Audit-Policy Visibility ^(can these checks even see anything?^) --->> "%REPORT%"
echo  Command: powershell -File tools\audit_policy_check.ps1>> "%REPORT%"
echo  Verifies process-creation / logon / account auditing and command-line>> "%REPORT%"
echo  logging are ON. When they are OFF, a CLEAN event result above may only>> "%REPORT%"
echo  mean the events were never recorded -- not that nothing happened.>> "%REPORT%"
del "%TEMP%\dz_auditpol.txt" 2>nul
del "%TEMP%\dz_auditpol_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\audit_policy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\audit_policy_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] Audit-policy check NOT performed -- tools\audit_policy_check.ps1 not found, so the audit cannot say whether the event-based checks can see anything.>> "%REPORT%"
    call :dz_finding WARNING 16 T1562.002 "Audit-policy check NOT performed - tools\audit_policy_check.ps1 missing"
)
if exist "%TEMP%\dz_auditpol.txt" (
    set "_APSEV="
    set /p _APSEV=<"%TEMP%\dz_auditpol.txt"
    call :dz_finding !_APSEV! 16 T1562.002 "Security auditing gaps - event-based checks may be blind"
    del "%TEMP%\dz_auditpol.txt" 2>nul
)
if exist "%TEMP%\dz_auditpol_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_auditpol_gap.txt"
    call :dz_finding !_GAPSEV! 16 T1562.002 "Audit-policy state NOT determined - auditpol unreadable or localized"
    del "%TEMP%\dz_auditpol_gap.txt" 2>nul
)
call :dz_logclear_read
if exist "%TEMP%\dz_ev4720_hit.txt" (
    call :dz_finding WARNING 16 T1136.001 "New local account(s) created"
    del "%TEMP%\dz_ev4720_hit.txt" 2>nul
)
if exist "%TEMP%\dz_ev4732_hit.txt" (
    call :dz_finding WARNING 16 T1098 "Account(s) added to a privileged group"
    del "%TEMP%\dz_ev4732_hit.txt" 2>nul
)
if exist "%TEMP%\dz_acctev4720_gap.txt" (
    rem A gap is its own row, one per check, under that check's technique.
    call :dz_finding WARNING 16 T1136.001 "New-account check (4720) NOT performed - the Security log could not be read"
    del "%TEMP%\dz_acctev4720_gap.txt" 2>nul
)
if exist "%TEMP%\dz_acctev4732_gap.txt" (
    call :dz_finding WARNING 16 T1098 "Privileged-group check (4732) NOT performed - the Security log could not be read"
    del "%TEMP%\dz_acctev4732_gap.txt" 2>nul
)
if exist "%TEMP%\dz_acctev_deferred.txt" (
    set "_AEDEF=0"
    set /p _AEDEF=<"%TEMP%\dz_acctev_deferred.txt"
    set /a DEFERRED_COUNT+=!_AEDEF!
    del "%TEMP%\dz_acctev_deferred.txt" 2>nul
)
set "_AEST="
if exist "%TEMP%\dz_acctev_state.txt" set /p _AEST=<"%TEMP%\dz_acctev_state.txt"
del "%TEMP%\dz_acctev_state.txt" 2>nul
if defined _AEST if "!_AEST:~0,6!"=="e4720=" set "ACCTEV_STATE=!_AEST!"
if not "!ACCTEV_STATE:~0,6!"=="e4720=" if exist "%SCRIPT_DIR%tools\account_events_check.ps1" (
    echo [WARNING] Account-event checks produced no verdict -- NOT performed: tools\account_events_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 16 T1136.001 "Account-event checks produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- Special Privilege Logon - Event 4672 --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4672 -Fields SubjectUserName,SubjectDomainName,PrivilegeList -Label "Special privilege logons - Event 4672"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4672" "SubjectUserName,SubjectDomainName,PrivilegeList" "Special privilege logons - Event 4672" 16 T1078

echo.>> "%REPORT%"
echo --- Failed Logins - Event 4625 (spray = many accounts, same source) --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4625 -Fields TargetUserName,TargetDomainName,LogonType,IpAddress,Status,SubStatus -Label "Failed sign-ins - Event 4625"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4625" "TargetUserName,TargetDomainName,LogonType,IpAddress,Status,SubStatus" "Failed sign-ins - Event 4625" 16 T1110.003

echo.>> "%REPORT%"
echo --- Successful Logins - Event 4624 --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4624 -Fields TargetUserName,TargetDomainName,LogonType,IpAddress,WorkstationName -Label "Successful sign-ins - Event 4624"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4624" "TargetUserName,TargetDomainName,LogonType,IpAddress,WorkstationName" "Successful sign-ins - Event 4624" 16 T1078

echo.>> "%REPORT%"
echo --- New Service Installed - Event 7045 --->> "%REPORT%"
:: Read by field POSITION from the record, never by findstr on the English
:: wevtutil /f:text labels: on a non-English Windows those labels do not
:: exist, nothing matched, and this printed "[OK] No recent service install
:: events" -- and a log it could not read was "[INFO] ... skipped".
del "%TEMP%\dz_svclist_gap.txt" 2>nul
del "%TEMP%\dz_svclist_deferred.txt" 2>nul
del "%TEMP%\dz_svclist_done.txt" 2>nul
echo  Command: powershell -Command "Get-WinEvent -FilterHashtable @{LogName='System'; Id=7045} -MaxEvents 20 | ForEach-Object { $_.TimeCreated.ToString('s') + '  ' + $_.Properties[0].Value + '  ' + $_.Properties[1].Value + '  ' + $_.Properties[4].Value }">> "%REPORT%"
if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check ServiceInstallList>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\event_scan_check.ps1 not found -- Service-install event listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 16 T1543.003 "Service-install event listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_svclist_gap.txt" (
    call :dz_finding WARNING 16 T1543.003 "Service-install event listing NOT performed - the System log could not be read"
    del "%TEMP%\dz_svclist_gap.txt" 2>nul
)
if exist "%TEMP%\dz_svclist_deferred.txt" (
    set "_SVLDEF=0"
    set /p _SVLDEF=<"%TEMP%\dz_svclist_deferred.txt"
    set /a DEFERRED_COUNT+=!_SVLDEF!
    del "%TEMP%\dz_svclist_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_svclist_done.txt" if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] Service-install event listing produced no verdict -- NOT performed: tools\event_scan_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 16 T1543.003 "Service-install event listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_svclist_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- Scheduled Task Changes - Events 4698, 4702 --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4698,4702 -Fields TaskName,SubjectUserName -Label "Scheduled task changes - Events 4698 and 4702"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4698,4702" "TaskName,SubjectUserName" "Scheduled task changes - Events 4698 and 4702" 16 T1053.005

echo.>> "%REPORT%"
echo --- PS Script Block Executions - Event 4104 --->> "%REPORT%"
del "%TEMP%\dz_sblist_gap.txt" 2>nul
del "%TEMP%\dz_sblist_deferred.txt" 2>nul
del "%TEMP%\dz_sblist_done.txt" 2>nul
echo  Command: powershell -File tools\event_scan_check.ps1 -Check ScriptBlockList>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check ScriptBlockList>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\event_scan_check.ps1 not found -- Script Block event listing NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 16 T1059.001 "Script Block event listing NOT performed - tool missing"
)
if exist "%TEMP%\dz_sblist_gap.txt" (
    call :dz_finding WARNING 16 T1059.001 "Script Block event listing NOT performed - the PowerShell log could not be read"
    del "%TEMP%\dz_sblist_gap.txt" 2>nul
)
if exist "%TEMP%\dz_sblist_deferred.txt" (
    set "_SLDEF=0"
    set /p _SLDEF=<"%TEMP%\dz_sblist_deferred.txt"
    set /a DEFERRED_COUNT+=!_SLDEF!
    del "%TEMP%\dz_sblist_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_sblist_done.txt" if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] Script Block event listing produced no verdict -- NOT performed: tools\event_scan_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 16 T1059.001 "Script Block event listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_sblist_done.txt" 2>nul

:: Compute UTC ISO timestamp for 24h ago. Used by all subsequent
:: wevtutil 4688 queries as an XPath SystemTime predicate so the
:: results are scoped to the last 24h regardless of how many events
:: the Security log has rotated through. Without this guard,
:: /c:N /rd:true on a busy system could be only the last few minutes.
for /f "usebackq" %%i in (`powershell -NoProfile -NonInteractive -Command "(Get-Date).ToUniversalTime().AddHours(-24).ToString('yyyy-MM-ddTHH:mm:ss.fffZ', [Globalization.CultureInfo]::InvariantCulture)"`) do set "WEVT_24H_AGO=%%i"
if not defined WEVT_24H_AGO set "WEVT_24H_AGO=1970-01-01T00:00:00.000Z"

echo.>> "%REPORT%"
echo --- Process Creation - Event 4688 (last 24h) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:200 /rd:true /f:text ^| select_lines.ps1 "TimeCreated" "Process Name" "Creator Process" "Command Line">> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4688) and TimeCreated[@SystemTime>='%WEVT_24H_AGO%']]]" /c:200 /rd:true /f:text > "%TEMP%\dz_evt.tmp" 2>nul
set "_WEV=!errorlevel!"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" "TimeCreated" "Process Name" "Creator Process" "Command Line">> "%REPORT%" 2>&1
set "_SEL=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
call :dz_evt_verdict 16 T1059 labels "Process-creation listing (Event 4688)"

echo.>> "%REPORT%"
echo --- Defender Alerts: 1116=Detected, 1117=Action --->> "%REPORT%"
echo  Command: wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /q:"*[System[(EventID=1116 or EventID=1117)]]" /c:20 /rd:true /f:text>> "%REPORT%"
wevtutil qe "Microsoft-Windows-Windows Defender/Operational" /q:"*[System[(EventID=1116 or EventID=1117)]]" /c:20 /rd:true /f:text>> "%REPORT%" 2>&1

echo.>> "%REPORT%"
echo --- Kerberos RC4 Tickets - Event 4769 (Kerberoasting IOC) --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4769 -Fields TargetUserName,ServiceName,TicketEncryptionType,IpAddress -Label "Kerberos service tickets - Event 4769"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4769" "TargetUserName,ServiceName,TicketEncryptionType,IpAddress" "Kerberos service tickets - Event 4769" 16 T1558.003

echo.>> "%REPORT%"
echo --- NTLM Auth - Event 4776 (Forest Blizzard relay IOC) --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4776 -Fields TargetUserName,Workstation,Status -Label "NTLM credential validation - Event 4776"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4776" "TargetUserName,Workstation,Status" "NTLM credential validation - Event 4776" 16 T1550.002
echo.>> "%REPORT%"

:: ====================================================================

:: ---- Section 16/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 16
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 16/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 16/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[17/18]%C_RESET% Nation-state threat indicators from MDDR 2023...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
(echo  [17/18] NATION-STATE THREAT INDICATORS - MDDR 2023)>> "%REPORT%"
echo  Volt Typhoon (China): LOLBin abuse, portproxy C2, SOHO pivot>> "%REPORT%"
echo  Forest Blizzard (Russia): CVE-2023-23397 NTLM relay, EWS pivot>> "%REPORT%"
echo  Midnight Blizzard (Russia): OAuth token replay, HTML smuggling>> "%REPORT%"
echo  Peach/Mango Sandstorm (Iran): GoldenSAML/ADFS, cloud pivot>> "%REPORT%"
echo  Jade/Diamond/Citrine/Ruby Sleet (DPRK): RMM tools, signed malware>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

echo.>> "%REPORT%"
echo --- [VOLT TYPHOON] netsh PortProxy C2 Tunnel Rules --->> "%REPORT%"
echo  Command: netsh interface portproxy show all>> "%REPORT%"
netsh interface portproxy show all>> "%REPORT%" 2>&1
del "%TEMP%\dz_portproxy_hit.txt" 2>nul
del "%TEMP%\dz_portproxy_gap.txt" 2>nul
del "%TEMP%\dz_portproxy_deferred.txt" 2>nul
del "%TEMP%\dz_portproxy_state.txt" 2>nul
echo  Command: powershell -File tools\portproxy_check.ps1   [reads HKLM\SYSTEM\CurrentControlSet\Services\PortProxy, where netsh stores the rules]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\portproxy_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\portproxy_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\portproxy_check.ps1 not found -- portproxy check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1090 "Portproxy check NOT performed - tool missing"
)
if exist "%TEMP%\dz_portproxy_hit.txt" (
    call :dz_finding WARNING 17 T1090 "netsh portproxy rules ACTIVE - Volt Typhoon C2 tunnel IOC"
    del "%TEMP%\dz_portproxy_hit.txt" 2>nul
)
if exist "%TEMP%\dz_portproxy_gap.txt" (
    call :dz_finding WARNING 17 T1090 "Portproxy check NOT performed - the PortProxy key could not be read"
    del "%TEMP%\dz_portproxy_gap.txt" 2>nul
)
if exist "%TEMP%\dz_portproxy_deferred.txt" (
    set "_PPDEF=0"
    set /p _PPDEF=<"%TEMP%\dz_portproxy_deferred.txt"
    set /a DEFERRED_COUNT+=!_PPDEF!
    del "%TEMP%\dz_portproxy_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_portproxy_state.txt" set /p _TS=<"%TEMP%\dz_portproxy_state.txt"
del "%TEMP%\dz_portproxy_state.txt" 2>nul
if defined _TS if "!_TS:~0,3!"=="pp=" set "PORTPROXY_STATE=!_TS!"
if not "!PORTPROXY_STATE:~0,3!"=="pp=" if exist "%SCRIPT_DIR%tools\portproxy_check.ps1" (
    echo [WARNING] Portproxy check produced no verdict -- NOT performed: tools\portproxy_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 17 T1090 "Portproxy check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- [VOLT TYPHOON] LOLBin Abuse in Event 4688 (last 24h) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:500 /rd:true /f:text ^| select_lines.ps1 "certutil" "mshta" "regsvr32" "cmstp" "installutil" "odbcconf">> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4688) and TimeCreated[@SystemTime>='%WEVT_24H_AGO%']]]" /c:500 /rd:true /f:text > "%TEMP%\dz_evt.tmp" 2>nul
set "_WEV=!errorlevel!"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" "certutil" "mshta" "regsvr32" "cmstp" "installutil" "odbcconf">> "%REPORT%" 2>&1
set "_SEL=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
call :dz_evt_verdict 17 T1059 list "LOLBin listing (Event 4688)"

echo.>> "%REPORT%"
echo --- [VOLT TYPHOON] Discovery Commands in Event 4688 (last 24h) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:500 /rd:true /f:text ^| select_lines.ps1 "nltest" "net group" "dsquery" "ldifde" "ntdsutil" "csvde">> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4688) and TimeCreated[@SystemTime>='%WEVT_24H_AGO%']]]" /c:500 /rd:true /f:text > "%TEMP%\dz_evt.tmp" 2>nul
set "_WEV=!errorlevel!"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" "nltest" "net group" "dsquery" "ldifde" "ntdsutil" "csvde">> "%REPORT%" 2>&1
set "_SEL=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
call :dz_evt_verdict 17 T1087 list "Discovery-command listing (Event 4688)"

echo.>> "%REPORT%"
echo --- [MIDNIGHT BLIZZARD] OAuth Identity Registrations --->> "%REPORT%"
echo  [INFO] Identity registrations are NORMAL for any signed-in Office/M365>> "%REPORT%"
echo  user -- their PRESENCE is not a finding. Midnight Blizzard's technique>> "%REPORT%"
echo  is REPLAY of stolen OAuth refresh tokens ^(T1528 / T1550.001^), which>> "%REPORT%"
echo  this registry snapshot cannot confirm or deny. Review the identities>> "%REPORT%"
echo  below for accounts or tenants you do not recognize, and correlate with>> "%REPORT%"
echo  Entra ID ^(Azure AD^) sign-in logs for impossible-travel/anomalous token use.>> "%REPORT%"
echo  Command: reg query "HKCU\Software\Microsoft\Office\16.0\Common\Identity\Identities" /s>> "%REPORT%"
reg query "HKCU\Software\Microsoft\Office\16.0\Common\Identity\Identities" /s>> "%REPORT%" 2>nul
if %errorlevel% neq 0 echo [INFO] No Office identity registrations listed under this key -- it is absent, or it could not be read. This listing says nothing about token replay either way.>> "%REPORT%"

echo.>> "%REPORT%"
echo --- [MIDNIGHT/AQUA BLIZZARD] Large HTML/HTA in Temp (HTML Smuggling) --->> "%REPORT%"
del "%TEMP%\dz_htmltemp_done.txt" 2>nul
del "%TEMP%\dz_htmltemp_hit.txt" 2>nul
del "%TEMP%\dz_htmltemp_gap.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check TempHtml>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check TempHtml>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Oversized HTML/HTA check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1027.006 "Oversized HTML/HTA check NOT performed - tool missing"
)
if exist "%TEMP%\dz_htmltemp_hit.txt" (
    call :dz_finding WARNING 17 T1027.006 "Oversized HTML/HTA in TEMP - HTML smuggling staging"
    del "%TEMP%\dz_htmltemp_hit.txt" 2>nul
)
if exist "%TEMP%\dz_htmltemp_gap.txt" (
    rem A gap is its own row, beside a hit or alone: part of the tree was not examined.
    call :dz_finding WARNING 17 T1027.006 "Oversized HTML/HTA check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_htmltemp_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_htmltemp_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Oversized HTML/HTA check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 17 T1027.006 "Oversized HTML/HTA check produced no verdict - NOT performed"
)
del "%TEMP%\dz_htmltemp_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [FOREST BLIZZARD] CVE-2023-23397 Outlook .msg Artefacts --->> "%REPORT%"
del "%TEMP%\dz_outlookmsg_done.txt" 2>nul
del "%TEMP%\dz_outlookmsg_hit.txt" 2>nul
del "%TEMP%\dz_outlookmsg_gap.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check OutlookMsg>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check OutlookMsg>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Outlook .msg/.oft check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1566.001 "Outlook .msg/.oft check NOT performed - tool missing"
)
if exist "%TEMP%\dz_outlookmsg_hit.txt" (
    call :dz_finding WARNING 17 T1566.001 "Recent Outlook .msg/.oft artefacts - review for CVE-2023-23397 NTLM relay"
    del "%TEMP%\dz_outlookmsg_hit.txt" 2>nul
)
if exist "%TEMP%\dz_outlookmsg_gap.txt" (
    rem A gap is its own row, beside a hit or alone: part of the tree was not examined.
    call :dz_finding WARNING 17 T1566.001 "Outlook .msg/.oft check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_outlookmsg_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_outlookmsg_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Outlook .msg/.oft check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 17 T1566.001 "Outlook .msg/.oft check produced no verdict - NOT performed"
)
del "%TEMP%\dz_outlookmsg_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [PEACH SANDSTORM] ADFS Service (GoldenSAML attack surface) --->> "%REPORT%"
echo  Command: sc query adfssrv>> "%REPORT%"
:: Only the service manager's own 1060 means the service does not exist.
:: This was "sc query adfssrv && set HIT", so ANY failure -- a service
:: whose DACL refuses us, a service manager that did not answer -- read
:: "[OK] ... not installed". Anything but 0 or 1060 is a raised gap; on a
:: standard-user token, access denied (5) is a counted deferral.
set "_ADFS_HIT="
sc query adfssrv >nul 2>nul
set "_ADFS_SC=%errorlevel%"
if "%_ADFS_SC%"=="0" set "_ADFS_HIT=1"
reg query "HKLM\SOFTWARE\Microsoft\ADFS" >nul 2>nul && set "_ADFS_HIT=1"
if defined _ADFS_HIT (
    sc query adfssrv>> "%REPORT%" 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\ADFS">> "%REPORT%" 2>nul
    rem Presence of ADFS is attack SURFACE, not evidence of compromise, so it
    rem is reported as context. Raising it would cry wolf on every machine that
    rem legitimately runs ADFS and teach the reader to ignore the tool.
    echo [INFO] ADFS detected -- GoldenSAML attack surface present. Not a compromise indicator by itself; keep it patched and monitored.>> "%REPORT%"
) else if "%_ADFS_SC%"=="1060" (
    echo [OK] ADFS not installed -- no GoldenSAML attack surface.>> "%REPORT%"
) else (
    echo [WARNING] ADFS check NOT performed -- the service manager did not say whether adfssrv exists, sc.exe exit code %_ADFS_SC%, so a GoldenSAML attack surface would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 17 T1078 "ADFS check NOT performed - the service manager did not answer for adfssrv"
)
set "_ADFS_HIT="
set "_ADFS_SC="

echo.>> "%REPORT%"
echo --- [MANGO SANDSTORM] Azure AD Connect (on-prem to cloud pivot) --->> "%REPORT%"
echo  Command: sc query ADSync>> "%REPORT%"
set "_AAD_HIT="
sc query ADSync >nul 2>nul
set "_AAD_SC=%errorlevel%"
if "%_AAD_SC%"=="0" set "_AAD_HIT=1"
reg query "HKLM\SOFTWARE\Microsoft\Azure AD Connect" >nul 2>nul && set "_AAD_HIT=1"
if defined _AAD_HIT (
    sc query "ADSync">> "%REPORT%" 2>nul
    reg query "HKLM\SOFTWARE\Microsoft\Azure AD Connect">> "%REPORT%" 2>nul
    rem Attack surface, not compromise -- see the ADFS note above.
    echo [INFO] Azure AD Connect detected -- on-prem to cloud pivot surface present. Not a compromise indicator by itself; keep it patched and monitored.>> "%REPORT%"
) else if "%_AAD_SC%"=="1060" (
    echo [OK] Azure AD Connect not installed -- no on-prem to cloud pivot.>> "%REPORT%"
) else (
    echo [WARNING] Azure AD Connect check NOT performed -- the service manager did not say whether ADSync exists, sc.exe exit code %_AAD_SC%, so an on-prem to cloud pivot surface would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 17 T1078 "Azure AD Connect check NOT performed - the service manager did not answer for ADSync"
)
set "_AAD_HIT="
set "_AAD_SC="

echo.>> "%REPORT%"
echo --- [ALL ACTORS] Password Spray Analysis (Event 4625 unique accounts) --->> "%REPORT%"
del "%TEMP%\dz_spray_hit.txt" 2>nul
del "%TEMP%\dz_spray_gap.txt" 2>nul
del "%TEMP%\dz_spray_deferred.txt" 2>nul
del "%TEMP%\dz_spray_done.txt" 2>nul
echo  Command: powershell -File tools\event_scan_check.ps1 -Check Spray>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check Spray>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\event_scan_check.ps1 not found -- password-spray check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1110.003 "Password-spray check NOT performed - tool missing"
)
if exist "%TEMP%\dz_spray_hit.txt" (
    call :dz_finding WARNING 17 T1110.003 "High unique account count in logon failures - possible password spray"
    del "%TEMP%\dz_spray_hit.txt" 2>nul
)
if exist "%TEMP%\dz_spray_gap.txt" (
    call :dz_finding WARNING 17 T1110.003 "Password-spray check NOT performed - the Security log could not be read"
    del "%TEMP%\dz_spray_gap.txt" 2>nul
)
if exist "%TEMP%\dz_spray_deferred.txt" (
    set "_SPDEF=0"
    set /p _SPDEF=<"%TEMP%\dz_spray_deferred.txt"
    set /a DEFERRED_COUNT+=!_SPDEF!
    del "%TEMP%\dz_spray_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_spray_done.txt" if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] Password-spray check produced no verdict -- NOT performed: tools\event_scan_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 17 T1110.003 "Password-spray check produced no verdict - NOT performed"
)
del "%TEMP%\dz_spray_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [DPRK] RMM Tool Processes (Diamond/Jade Sleet IOC) --->> "%REPORT%"
echo [INFO] Remote-access tools are graded once, in Section 4, from the same process snapshot its other checks read. Result there: !RMM_STATE!   [run = tools found running, inst = tools found installed]>> "%REPORT%"

echo.>> "%REPORT%"
echo --- [DPRK] RMM Software Installed --->> "%REPORT%"
echo [INFO] Installed remote-access tools are listed in Section 4 with the running ones. Result there: !RMM_STATE!>> "%REPORT%"

echo.>> "%REPORT%"
echo --- [ALL ACTORS] Cobalt Strike Named Pipes (MDDR: most abused C2 tool) --->> "%REPORT%"
echo  Command: powershell -File tools\named_pipe_check.ps1 -Set CobaltStrike>> "%REPORT%"
del "%TEMP%\dz_pipes_cs_hit.txt" 2>nul
del "%TEMP%\dz_pipes_cs_gap.txt" 2>nul
del "%TEMP%\dz_pipes_cs_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\named_pipe_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\named_pipe_check.ps1" -Set CobaltStrike>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\named_pipe_check.ps1 not found -- CobaltStrike named-pipe check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1071 "Cobalt Strike named-pipe check NOT performed - tool missing"
)
if exist "%TEMP%\dz_pipes_cs_hit.txt" (
    call :dz_finding WARNING 17 T1071 "Cobalt Strike default named pipe present"
    del "%TEMP%\dz_pipes_cs_hit.txt" 2>nul
)
if exist "%TEMP%\dz_pipes_cs_gap.txt" (
    rem A gap is its own row: the pipe list could not be read.
    call :dz_finding WARNING 17 T1071 "Cobalt Strike named-pipe check NOT performed - the pipe list could not be read"
    del "%TEMP%\dz_pipes_cs_gap.txt" 2>nul
)
set "_PCST="
if exist "%TEMP%\dz_pipes_cs_state.txt" set /p _PCST=<"%TEMP%\dz_pipes_cs_state.txt"
del "%TEMP%\dz_pipes_cs_state.txt" 2>nul
if defined _PCST if "!_PCST:~0,3!"=="cs=" set "PIPES_CS_STATE=!_PCST!"
if not "!PIPES_CS_STATE:~0,3!"=="cs=" if exist "%SCRIPT_DIR%tools\named_pipe_check.ps1" (
    echo [WARNING] Cobalt Strike named-pipe check produced no verdict -- NOT performed: tools\named_pipe_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 17 T1071 "Cobalt Strike named-pipe check produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- [ALL ACTORS] WMI Permanent Subscriptions (stealthy persistence) --->> "%REPORT%"
echo  Command: powershell -File tools\wmi_subscription_check.ps1>> "%REPORT%"
del "%TEMP%\dz_wmi_filter_hit.txt" 2>nul
del "%TEMP%\dz_wmi_cmd_hit.txt" 2>nul
del "%TEMP%\dz_wmi_script_hit.txt" 2>nul
del "%TEMP%\dz_wmisub_gap.txt" 2>nul
del "%TEMP%\dz_wmisub_deferred.txt" 2>nul
del "%TEMP%\dz_wmisub_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\wmi_subscription_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\wmi_subscription_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\wmi_subscription_check.ps1 not found -- WMI subscription checks NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1546.003 "WMI subscription checks NOT performed - tool missing"
)
if exist "%TEMP%\dz_wmi_filter_hit.txt" (
    call :dz_finding WARNING 17 T1546.003 "Non-default WMI EventFilter - stealthy persistence"
    del "%TEMP%\dz_wmi_filter_hit.txt" 2>nul
)
if exist "%TEMP%\dz_wmi_cmd_hit.txt" (
    call :dz_finding WARNING 17 T1546.003 "WMI CommandLineEventConsumer present - stealthy persistence"
    del "%TEMP%\dz_wmi_cmd_hit.txt" 2>nul
)
if exist "%TEMP%\dz_wmi_script_hit.txt" (
    call :dz_finding WARNING 17 T1546.003 "WMI ActiveScriptEventConsumer present - stealthy persistence"
    del "%TEMP%\dz_wmi_script_hit.txt" 2>nul
)
if exist "%TEMP%\dz_wmisub_gap.txt" (
    rem A gap is its own row: root\subscription could not be queried.
    call :dz_finding WARNING 17 T1546.003 "WMI subscription checks NOT performed - root\subscription could not be queried"
    del "%TEMP%\dz_wmisub_gap.txt" 2>nul
)
if exist "%TEMP%\dz_wmisub_deferred.txt" (
    set "_WSDEF=0"
    set /p _WSDEF=<"%TEMP%\dz_wmisub_deferred.txt"
    set /a DEFERRED_COUNT+=!_WSDEF!
    del "%TEMP%\dz_wmisub_deferred.txt" 2>nul
)
set "_WSST="
if exist "%TEMP%\dz_wmisub_state.txt" set /p _WSST=<"%TEMP%\dz_wmisub_state.txt"
del "%TEMP%\dz_wmisub_state.txt" 2>nul
if defined _WSST if "!_WSST:~0,7!"=="filter=" set "WMISUB_STATE=!_WSST!"
if not "!WMISUB_STATE:~0,7!"=="filter=" if exist "%SCRIPT_DIR%tools\wmi_subscription_check.ps1" (
    echo [WARNING] WMI subscription checks produced no verdict -- NOT performed: tools\wmi_subscription_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 17 T1546.003 "WMI subscription checks produced no verdict - NOT performed"
)

echo.>> "%REPORT%"
echo --- [CHINA/VOLT TYPHOON] Kerberos RC4 Encryption Types --->> "%REPORT%"
echo  Command: reg query "HKLM\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System\Kerberos\Parameters" /v SupportedEncryptionTypes>> "%REPORT%"
call :dz_polval KerbEnc 17 T1558.003 "Kerberos encryption-type check"

echo.>> "%REPORT%"
echo --- [DPRK/RUBY SLEET] Recently Installed Root Certificates --->> "%REPORT%"
:: Judged by when Windows WROTE each root's registry key, not its NotBefore
:: date: NotBefore is chosen by whoever made the certificate, so a fake root
:: backdated two years and planted yesterday read "[OK] No new root
:: certificates installed in last 90 days." (tools\root_cert_check.ps1)
echo  Command: powershell -File tools\root_cert_check.ps1>> "%REPORT%"
del "%TEMP%\dz_rootcert_hit.txt" 2>nul
del "%TEMP%\dz_rootcert_gap.txt" 2>nul
del "%TEMP%\dz_rootcert_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\root_cert_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\root_cert_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\root_cert_check.ps1 not found -- root certificate check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1553.004 "Root certificate check NOT performed - tool missing"
)
if exist "%TEMP%\dz_rootcert_hit.txt" (
    call :dz_finding WARNING 17 T1553.004 "Root certificate installed in the last 90 days"
    del "%TEMP%\dz_rootcert_hit.txt" 2>nul
)
if exist "%TEMP%\dz_rootcert_gap.txt" (
    call :dz_finding WARNING 17 T1553.004 "Root certificate check NOT performed in full - a certificate store could not be read"
    del "%TEMP%\dz_rootcert_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_rootcert_done.txt" if exist "%SCRIPT_DIR%tools\root_cert_check.ps1" (
    echo [WARNING] Root certificate check produced no verdict -- NOT performed: tools\root_cert_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 17 T1553.004 "Root certificate check produced no verdict - NOT performed"
)
del "%TEMP%\dz_rootcert_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [VOLT TYPHOON] VPN Client Processes --->> "%REPORT%"
echo  Command: Get-CimInstance Win32_Process ^| findstr /i vpn-client-names>> "%REPORT%"
:: CIM instead of wmic (removed on 24H2+) so this actually runs on current
:: Windows; a raised NOT-performed gap only if process enumeration genuinely fails.
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -Command "Get-CimInstance Win32_Process -ErrorAction SilentlyContinue | ForEach-Object { $_.Name+'  '+$_.ProcessId+'  '+$_.ExecutablePath }" > "%TEMP%\dz_pipe.tmp" 2>nul
set "_ENUMVPN="
for %%z in ("%TEMP%\dz_pipe.tmp") do if %%~zz GTR 100 set "_ENUMVPN=1"
if not defined _ENUMVPN goto :sec17_vpn_skip
findstr /i /c:"FortiClient" /c:"GlobalProtect" /c:"pulse" /c:"ivanti" /c:"vpnclient" "%TEMP%\dz_pipe.tmp">> "%REPORT%"
if errorlevel 1 echo [OK] No targeted VPN client processes running.>> "%REPORT%"
goto :sec17_vpn_done
:sec17_vpn_skip
echo [WARNING] VPN client listing NOT performed -- the process list could not be read, so a running FortiClient, GlobalProtect or Pulse client would not be listed.>> "%REPORT%"
call :dz_finding WARNING 17 T1057 "VPN client listing NOT performed - the process list could not be read"
:sec17_vpn_done
del "%TEMP%\dz_pipe.tmp" 2>nul
set "_ENUMVPN="
echo.>> "%REPORT%"

echo --- [LINEN/VIOLET TYPHOON] Accessibility Login-Screen Backdoor (T1546.008) --->> "%REPORT%"
echo MITRE T1546.008: Chinese nation-state actors Linen Typhoon and Violet Typhoon were>> "%REPORT%"
echo observed using accessibility binary hijacking alongside SharePoint CVE exploitation.>> "%REPORT%"
echo Two methods: (1) WinRE file swap of sethc.exe/utilman.exe with cmd.exe (BitLocker>> "%REPORT%"
echo stops this); (2) IFEO Debugger registry entry (no file modification needed, bypasses>> "%REPORT%"
echo Windows Resource Protection). Pressing Shift x5 or Win+U at login screen then gives>> "%REPORT%"
echo an unauthenticated SYSTEM-level command prompt. Effective against RDP connections too.>> "%REPORT%"
echo.>> "%REPORT%"
echo Check IFEO Debugger entries for all 8 known accessibility targets: >> "%REPORT%"
echo  (the registry was read once, in Section 13; this states that verdict)>> "%REPORT%"
del "%TEMP%\dz_accbin_hit.txt" 2>nul
del "%TEMP%\dz_accbin_missing.txt" 2>nul
del "%TEMP%\dz_accbin_odd.txt" 2>nul
del "%TEMP%\dz_accbin_gap.txt" 2>nul
del "%TEMP%\dz_accbin_deferred.txt" 2>nul
del "%TEMP%\dz_accbin_state.txt" 2>nul
echo  Command: powershell -File tools\accessibility_backdoor_check.ps1 -Part Binaries>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" -Part Binaries -IfeoState "%ACCIFEO_STATE%" -DefenderMode "%DEFCORE_MODE%">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\accessibility_backdoor_check.ps1 not found -- accessibility binary and Defender-history checks NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 17 T1546.008 "Accessibility binary check NOT performed - tool missing"
)
if exist "%TEMP%\dz_accbin_hit.txt" (
    call :dz_finding CRITICAL 17 T1546.008 "Accessibility binary hijack, tampering or prior Defender detection"
    del "%TEMP%\dz_accbin_hit.txt" 2>nul
)
if exist "%TEMP%\dz_accbin_odd.txt" (
    call :dz_finding WARNING 17 T1546.008 "Accessibility binary does not have the built-in name and signer Windows gives it - it may have been swapped"
    del "%TEMP%\dz_accbin_odd.txt" 2>nul
)
if exist "%TEMP%\dz_accbin_missing.txt" (
    call :dz_finding WARNING 17 T1546.008 "Accessibility binary missing from the system directory"
    del "%TEMP%\dz_accbin_missing.txt" 2>nul
)
if exist "%TEMP%\dz_accbin_gap.txt" (
    rem A gap is its own row, beside a hit or alone.
    call :dz_finding WARNING 17 T1546.008 "Accessibility binary or Defender-history check NOT performed - could not be read"
    del "%TEMP%\dz_accbin_gap.txt" 2>nul
)
if exist "%TEMP%\dz_accbin_deferred.txt" (
    set "_ABDEF=0"
    set /p _ABDEF=<"%TEMP%\dz_accbin_deferred.txt"
    set /a DEFERRED_COUNT+=!_ABDEF!
    del "%TEMP%\dz_accbin_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_accbin_state.txt" set /p _TS=<"%TEMP%\dz_accbin_state.txt"
del "%TEMP%\dz_accbin_state.txt" 2>nul
if defined _TS if "!_TS:~0,5!"=="bins=" set "ACCBIN_STATE=!_TS!"
if not "!ACCBIN_STATE:~0,5!"=="bins=" if exist "%SCRIPT_DIR%tools\accessibility_backdoor_check.ps1" (
    echo [WARNING] Accessibility binary check produced no verdict -- NOT performed: tools\accessibility_backdoor_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 17 T1546.008 "Accessibility binary check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"


echo.>> "%REPORT%"
echo --- Cross-API Consistency ^(is the OS telling us the truth?^) --->> "%REPORT%"
echo  Command: powershell -File tools\cross_api_check.ps1>> "%REPORT%"
echo  Reads processes, services and scheduled tasks through independent APIs and>> "%REPORT%"
echo  flags disagreement -- the one positive rootkit signal a user-mode tool can>> "%REPORT%"
echo  get. Also detects Tarrask-style hidden tasks ^(missing SD^).>> "%REPORT%"
del "%TEMP%\dz_crossapi.txt" 2>nul
del "%TEMP%\dz_crossapi_gap.txt" 2>nul
del "%TEMP%\dz_crossapi_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\cross_api_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\cross_api_check.ps1">> "%REPORT%" 2>&1
) else (
    echo  [WARNING] Cross-API and hidden-task check NOT performed -- tools\cross_api_check.ps1 not found, so a rootkit that hides a process, service or task from one API would go unseen.>> "%REPORT%"
    call :dz_finding WARNING 17 T1014 "Cross-API and hidden-task check NOT performed - tools\cross_api_check.ps1 missing"
)
if exist "%TEMP%\dz_crossapi.txt" (
    set "_CASEV="
    set /p _CASEV=<"%TEMP%\dz_crossapi.txt"
    call :dz_finding !_CASEV! 17 T1014 "Cross-API disagreement or hidden task - rootkit indicator"
    del "%TEMP%\dz_crossapi.txt" 2>nul
)
if exist "%TEMP%\dz_crossapi_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_crossapi_gap.txt"
    call :dz_finding !_GAPSEV! 17 T1014 "Cross-API or hidden-task check NOT performed - an enumeration failed or was implausible"
    del "%TEMP%\dz_crossapi_gap.txt" 2>nul
)
if exist "%TEMP%\dz_crossapi_deferred.txt" (
    rem The tool DEFERRED a check this token cannot perform. Counted as
    rem deferred, never raised: a deferral is not a finding, and the first
    rem standard-user field run put one in the ledger with nothing printed.
    set "_CADEF=0"
    set /p _CADEF=<"%TEMP%\dz_crossapi_deferred.txt"
    set /a DEFERRED_COUNT+=!_CADEF!
    del "%TEMP%\dz_crossapi_deferred.txt" 2>nul
)

rem ---- Baseline / differential analysis (T1543/T1053/T1136 -- novel-actor) ----
rem Every other check asks "does this match known-bad?". This one asks "is
rem anything different from how this machine used to be?" -- the only question
rem that catches bespoke tooling written for one target. Diff runs
rem AUTOMATICALLY whenever a baseline exists, so users get change detection
rem without remembering a flag; -baseline captures/refreshes one.
echo.>> "%REPORT%"
set "BASELINE_FILE=%OUTDIR%\baseline.snapshot"
del "%TEMP%\dz_baseline.txt" 2>nul
del "%TEMP%\dz_baseline_gap.txt" 2>nul
if "%BASELINE_SKIP%"=="1" (
    echo  [INFO] Baseline analysis skipped ^(-noBaseline^).>> "%REPORT%"
) else (
    if not exist "%SCRIPT_DIR%tools\baseline_diff.ps1" (
        echo  [WARNING] Baseline analysis NOT performed -- tools\baseline_diff.ps1 not found.>> "%REPORT%"
        call :dz_finding WARNING 17 BASELINE "Baseline analysis NOT performed - tools\baseline_diff.ps1 missing"
    ) else (
        if "%BASELINE_SAVE%"=="1" (
            "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\baseline_diff.ps1" -Mode Save -Path "!BASELINE_FILE!">> "%REPORT%" 2>&1
        ) else (
            "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\baseline_diff.ps1" -Mode Diff -Path "!BASELINE_FILE!">> "%REPORT%" 2>&1
        )
    )
)
if exist "%TEMP%\dz_baseline.txt" (
    set "_BLSEV="
    set /p _BLSEV=<"%TEMP%\dz_baseline.txt"
    call :dz_finding !_BLSEV! 17 BASELINE "State changed since the saved baseline - review new/changed items"
    del "%TEMP%\dz_baseline.txt" 2>nul
)
if exist "%TEMP%\dz_baseline_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_baseline_gap.txt"
    call :dz_finding !_GAPSEV! 17 BASELINE "Baseline not captured or not compared in full - a snapshot or a category could not be read"
    del "%TEMP%\dz_baseline_gap.txt" 2>nul
)

:: ---- Section 17/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 17
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 17/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 17/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
echo %C_CYAN%[18/18]%C_RESET% CTI-enhanced TTP detection (2024-2026 threat landscape)...
:: ====================================================================
echo ====================================================================>> "%REPORT%"
echo  [18/18] CTI-DRIVEN IOC SWEEP AND TTP DETECTION>> "%REPORT%"
echo  Source: SENTINEL-X CTI Skill + MITRE ATT^&CK v15+>> "%REPORT%"
echo  IOC Files: %SCRIPT_DIR%ThreatLists\>> "%REPORT%"
echo  Coverage: APT, Ransomware, Credential, Supply Chain, LOLBins, C2,>> "%REPORT%"
echo  DLL hijacking, BYOVD, AiTM phishing, COM hijacking, cloud token theft,>> "%REPORT%"
echo  living-off-the-cloud techniques, and 2024-2026 threat landscape TTPs.>> "%REPORT%"
echo  Scanned: %date% %time%>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

:: Check if ThreatLists directory exists with IOC files.
:: Runtime path is primary (it has the freshest INIT 10/14 fetches AND
:: any -updateTTP mirror writes); repo path is fallback for hosts that
:: haven't run the seed step yet or have a broken OUTDIR. (closes #106)
set "IOCDIR=%OUTDIR%\ThreatLists"
if not exist "%IOCDIR%\ioc_processes.txt" set "IOCDIR=%SCRIPT_DIR%ThreatLists"
if not exist "%IOCDIR%\ioc_processes.txt" (
    rem Nothing below can run without the lists. This used to print [SKIP],
    rem raise nothing and leave IOC_GAPS at 0, so the dashboard tile read PASS.
    rem Nine file-based matches are skipped: 18a to 18h and 18k.
    echo [WARNING] IOC sweep NOT performed -- no ThreatLists folder was found, so none of the file-based IOC matches ran.>> "%REPORT%"
    call :dz_finding WARNING 18 IOCSWEEP "IOC sweep NOT performed - no ThreatLists folder found"
    set "IOC_GAPS=9"
    echo    Checked: !OUTDIR!\ThreatLists\>> "%REPORT%"
    echo    Checked: !SCRIPT_DIR!ThreatLists\>> "%REPORT%"
    echo  [INFO] Place IOC files in either location or run with -updateTTP.>> "%REPORT%"
    echo %C_MAGENTA%[18/18] Skipped%C_RESET% - no IOC files found. Continuing with inline CTI checks.
    goto :sec18_ctilive
)
echo  IOC directory: %IOCDIR%>> "%REPORT%"
echo  PROVENANCE: the IOC lists below are a point-in-time snapshot from the>> "%REPORT%"
echo  SENTINEL-X CTI skill / MITRE ATT^&CK, seeded from the release baseline>> "%REPORT%"
echo  and refreshed with -updateTTP ^(online^) or -importTTP ^(offline^). They>> "%REPORT%"
echo  go STALE between refreshes -- see ttp_manifest.txt for the generation>> "%REPORT%"
echo  date. A match is an INDICATOR to investigate, not proof of compromise;>> "%REPORT%"
echo  no match is not proof of cleanliness ^(only these known IOCs were checked^).>> "%REPORT%"
:: Where the IOC sweep begins in the report: the summary counts the checks
:: below that could not run, so it never calls a partial sweep an all-clear.
for %%z in ("%REPORT%") do set "IOC_FROM=%%~zz"
:: (No copy needed -- runtime IS the source of truth from this point on.
:: The early seed step at OUTDIR setup already pre-populated runtime from
:: the repo baseline; INIT 10/14 refreshed it with upstream content.)

echo.>> "%REPORT%"
echo --- [18a] Process IOC Match --->> "%REPORT%"
echo  Command: powershell -Command "$f = @(Get-Content '%IOCDIR:'=''%\ioc_processes.txt' | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') } | ForEach-Object { $_.Trim().ToLower() }); Get-CimInstance Win32_Process | Where-Object { $l = ($_.Name + '  ' + $_.ProcessId + '  ' + $_.ExecutablePath).ToLower(); @($f | Where-Object { $l.Contains($_) }).Count } | Select-Object Name, ProcessId, ExecutablePath">> "%REPORT%"
echo  Matching running processes against ioc_processes.txt>> "%REPORT%"
:: wmic was removed in Windows 11 24H2+; the old `wmic | findstr` pipeline
:: printed [OK] with zero processes examined when wmic was absent. Enumerate
:: via CIM into a temp file so a failed/empty enumeration is detectable and
:: raised as a NOT-performed gap instead of masquerading as a clean result.
:: tools\ioc_proc_snapshot.ps1 writes the same "Name  PID  Path" lines and a
:: scope line: a standard-user token is not shown the path of a process
:: another account or an elevated token runs, and the [OK] below used to
:: cover every process while those were matched by name alone.
del "%TEMP%\dz_proc18a.tmp" 2>nul
del "%TEMP%\dz_proc18a_scope.txt" 2>nul
del "%TEMP%\dz_proc18a_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\ioc_proc_snapshot.ps1" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ioc_proc_snapshot.ps1" -Field ExecutablePath -OutFile "%TEMP%\dz_proc18a.tmp" -ScopeFile "%TEMP%\dz_proc18a_scope.txt" -DeferredFile "%TEMP%\dz_proc18a_deferred.txt" 2>nul
set "_ENUM18A="
if exist "%TEMP%\dz_proc18a.tmp" for %%z in ("%TEMP%\dz_proc18a.tmp") do if %%~zz GTR 100 set "_ENUM18A=1"
if defined _ENUM18A goto :sec18a_match
echo [WARNING] Process IOC match NOT performed -- running processes could not be listed.>> "%REPORT%"
call :dz_finding WARNING 18 T1057 "Process IOC match NOT performed - processes not enumerable"
goto :sec18a_done
:sec18a_match
:: select_lines, not findstr /g: -- findstr took the list's comment lines as
:: search strings, let its date header decide literal vs regex matching,
:: and its failure (list unreadable, a line too long) left the errorlevel
:: of the SECOND findstr in the pipe, which read [OK]. select_lines skips
:: comments, matches literally, and exits 2 when it had nothing to match.
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_proc18a.tmp" -PatternFile "%IOCDIR%\ioc_processes.txt">> "%REPORT%" 2>&1
set "_SEL18A=!errorlevel!"
if "!_SEL18A!"=="0" goto :sec18a_hit
if "!_SEL18A!"=="1" goto :sec18a_clean
echo [WARNING] Process IOC match NOT performed -- ioc_processes.txt could not be read or holds no entries, or the snapshot matched against it could not be read; select_lines exit !_SEL18A!.>> "%REPORT%"
call :dz_finding WARNING 18 T1057 "Process IOC match NOT performed - list unreadable or empty"
goto :sec18a_done
:sec18a_hit
echo [WARNING] Process IOC matches found above. Investigate immediately.>> "%REPORT%"
set /a IOC_HITS+=1
call :dz_finding WARNING 18 T1057 "Process IOC match"
goto :sec18a_done
:sec18a_clean
echo [OK] No process IOC matches.>> "%REPORT%"
:sec18a_done
if exist "%TEMP%\dz_proc18a_scope.txt" type "%TEMP%\dz_proc18a_scope.txt">> "%REPORT%"
if exist "%TEMP%\dz_proc18a_deferred.txt" set /a DEFERRED_COUNT+=1
del "%TEMP%\dz_proc18a_scope.txt" 2>nul
del "%TEMP%\dz_proc18a_deferred.txt" 2>nul
set "_SEL18A="
set "_ENUM18A="
del "%TEMP%\dz_proc18a.tmp" 2>nul

echo.>> "%REPORT%"
echo --- [18b] Named Pipe IOC Match --->> "%REPORT%"
echo  Command: powershell -Command "Get-ChildItem \\.\pipe\ -EA SilentlyContinue">> "%REPORT%"
echo  Matching named pipes against ioc_named_pipes.txt>> "%REPORT%"
:: The list path comes from the environment (cmd's variables are the child's
:: environment), never pasted between single quotes: a profile folder like
:: C:\Users\O'Brien made each of these blocks a parse error that printed no
:: verdict and raised nothing, and the summary then read [OK]. Each block also
:: ends by writing its dz_iochit_18X_done.txt; without it, the check stopped
:: before a verdict and that is a raised gap too.
echo $iocFile = Join-Path $env:IOCDIR 'ioc_named_pipes.txt' > "%PSRUN%"
echo $patterns=if(Test-Path $iocFile){Get-Content $iocFile ^| Where-Object {$_ -and $_ -notmatch '^^\s*#'}} >> "%PSRUN%"
echo $pipes=Get-ChildItem \\.\pipe\ -EA SilentlyContinue >> "%PSRUN%"
echo $hits=@() >> "%PSRUN%"
echo foreach($p in $patterns){try{$m=$pipes ^| Where-Object {$_.Name -match $p}; if($m){$hits+=$m}}catch{}} >> "%PSRUN%"
echo if(-not $patterns){'[WARNING] Named pipe IOC match NOT performed -- ioc_named_pipes.txt is missing or holds no entries.'; New-Item "$env:TEMP\dz_iochit_18b_gap.txt" -Force ^| Out-Null}elseif(-not $pipes){'[WARNING] Named pipe IOC match NOT performed -- the named pipes could not be listed.'; New-Item "$env:TEMP\dz_iochit_18b_gap.txt" -Force ^| Out-Null}elseif($hits.Count -gt 0){$hits ^| Select-Object -Unique Name; '[WARNING] Named pipe IOC matches found.'; New-Item "$env:TEMP\dz_iochit_18b.txt" -Force ^| Out-Null}else{'[OK] No named pipe IOC matches.'} >> "%PSRUN%"
echo New-Item "$env:TEMP\dz_iochit_18b_done.txt" -Force ^| Out-Null >> "%PSRUN%"
del "%TEMP%\dz_iochit_18b.txt" 2>nul
del "%TEMP%\dz_iochit_18b_gap.txt" 2>nul
del "%TEMP%\dz_iochit_18b_done.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_iochit_18b.txt" (
    set /a IOC_HITS+=1
    call :dz_finding WARNING 18 T1071 "Named pipe IOC match"
    del "%TEMP%\dz_iochit_18b.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18b_gap.txt" (
    call :dz_finding WARNING 18 T1071 "Named pipe IOC match NOT performed - list unreadable or empty, or pipes not enumerable"
    del "%TEMP%\dz_iochit_18b_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_iochit_18b_done.txt" (
    echo [WARNING] Named pipe IOC match NOT performed -- its PowerShell check stopped before reaching a verdict; the error is above.>> "%REPORT%"
    call :dz_finding WARNING 18 T1071 "Named pipe IOC match NOT performed - the check stopped before a verdict"
)
del "%TEMP%\dz_iochit_18b_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [18c] Service IOC Match --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_Service -EA SilentlyContinue">> "%REPORT%"
echo  Matching services against ioc_services.txt>> "%REPORT%"
echo $iocFile = Join-Path $env:IOCDIR 'ioc_services.txt' > "%PSRUN%"
echo $patterns=if(Test-Path $iocFile){Get-Content $iocFile ^| Where-Object {$_ -and $_ -notmatch '^^\s*#'}} >> "%PSRUN%"
echo $svcs=Get-CimInstance Win32_Service -EA SilentlyContinue >> "%PSRUN%"
echo $hits=@() >> "%PSRUN%"
echo foreach($p in $patterns){try{$m=$svcs ^| Where-Object {$_.Name -match $p -or $_.DisplayName -match $p}; if($m){$hits+=$m}}catch{}} >> "%PSRUN%"
echo if(-not $patterns){'[WARNING] Service IOC match NOT performed -- ioc_services.txt is missing or holds no entries.'; New-Item "$env:TEMP\dz_iochit_18c_gap.txt" -Force ^| Out-Null}elseif(-not $svcs){'[WARNING] Service IOC match NOT performed -- the services could not be listed.'; New-Item "$env:TEMP\dz_iochit_18c_gap.txt" -Force ^| Out-Null}elseif($hits.Count -gt 0){$hits ^| Select-Object Name,State,PathName ^| Format-Table -AutoSize; '[WARNING] Service IOC matches found.'; New-Item "$env:TEMP\dz_iochit_18c.txt" -Force ^| Out-Null}else{'[OK] No service IOC matches.'} >> "%PSRUN%"
echo New-Item "$env:TEMP\dz_iochit_18c_done.txt" -Force ^| Out-Null >> "%PSRUN%"
del "%TEMP%\dz_iochit_18c.txt" 2>nul
del "%TEMP%\dz_iochit_18c_gap.txt" 2>nul
del "%TEMP%\dz_iochit_18c_done.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_iochit_18c.txt" (
    set /a IOC_HITS+=1
    call :dz_finding WARNING 18 T1543 "Service IOC match"
    del "%TEMP%\dz_iochit_18c.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18c_gap.txt" (
    call :dz_finding WARNING 18 T1543 "Service IOC match NOT performed - list unreadable or empty, or services not enumerable"
    del "%TEMP%\dz_iochit_18c_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_iochit_18c_done.txt" (
    echo [WARNING] Service IOC match NOT performed -- its PowerShell check stopped before reaching a verdict; the error is above.>> "%REPORT%"
    call :dz_finding WARNING 18 T1543 "Service IOC match NOT performed - the check stopped before a verdict"
)
del "%TEMP%\dz_iochit_18c_done.txt" 2>nul

echo.>> "%REPORT%"
echo --- [18d] Suspicious File Path IOC Check --->> "%REPORT%"
echo  Command: powershell -Command "foreach($p in Get-Content '%IOCDIR:'=''%\ioc_file_paths.txt'){ if($p.Trim() -and -not $p.StartsWith('#')){ $e = [Environment]::ExpandEnvironmentVariables($p.Trim()); $dt = ''; if($e -like '[A-Za-z]:\*'){ try { $dt = [string]([IO.DriveInfo]$e.Substring(0,1)).DriveType } catch {} }; if($dt -eq 'NoRootDirectory'){ continue }; if(@('Fixed','Removable','Ram') -notcontains $dt){ 'not on a local drive, not opened: ' + $e; continue }; try { $null = [IO.File]::GetAttributes($e); $e } catch { $_.Exception.InnerException.GetType().Name + ': ' + $e } } }">> "%REPORT%"
echo  Checking for known malware staging paths from ioc_file_paths.txt>> "%REPORT%"
:: Each path is asked for BY NAME (GetAttributes needs no right to list the
:: folder), and absent only when its folder ANSWERS without it or does not
:: exist. This was Test-Path, which reads "access denied" as "not there", so
:: a staging folder that refused us printed [OK]. A path that could not be
:: checked is named and raised; on a standard-user token, a folder outside
:: the user's own profile that refuses to list is a counted deferral.
echo $iocFile = Join-Path $env:IOCDIR 'ioc_file_paths.txt' > "%PSRUN%"
echo $paths=@(if(Test-Path $iocFile){Get-Content $iocFile ^| Where-Object {$_.Trim() -and $_ -notmatch '^^\s*#'}}) >> "%PSRUN%"
echo $adm=$false; try{ $adm=(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') }catch{} >> "%PSRUN%"
echo $own=@(@($env:USERPROFILE,$env:TEMP,$env:LOCALAPPDATA,$env:APPDATA) ^| Where-Object {$_} ^| ForEach-Object {$_.TrimEnd('\')+'\'}) >> "%PSRUN%"
echo $hits=@(); $unread=@(); $deferred=@() >> "%PSRUN%"
echo foreach($p in $paths){ >> "%PSRUN%"
echo   $e=[System.Environment]::ExpandEnvironmentVariables($p.Trim()); $why='' >> "%PSRUN%"
echo   $dt=''; if($e -like '[A-Za-z]:\*'){ try{ $dt=[string]([IO.DriveInfo]$e.Substring(0,1)).DriveType }catch{} } >> "%PSRUN%"
echo   if($dt -eq 'NoRootDirectory'){ continue } >> "%PSRUN%"
echo   if(@('Fixed','Removable','Ram') -notcontains $dt){ $unread+=($e+' - not a path on a local drive, so it was not opened'); continue } >> "%PSRUN%"
echo   try{ $null=[IO.File]::GetAttributes($e); $hits+=$e; continue }catch{ $x=$_.Exception; if($x.InnerException){$x=$x.InnerException}; $why=$x.GetType().Name } >> "%PSRUN%"
echo   $dir=[IO.Path]::GetDirectoryName($e); $leaf=[IO.Path]::GetFileName($e) >> "%PSRUN%"
echo   if(-not $dir -or -not $leaf){ $unread+=($e+' - not a full path'); continue } >> "%PSRUN%"
echo   $names=$null >> "%PSRUN%"
echo   try{ $names=@([IO.Directory]::GetFileSystemEntries($dir) ^| ForEach-Object {[IO.Path]::GetFileName($_)}) }catch [System.IO.DirectoryNotFoundException]{ continue }catch{ >> "%PSRUN%"
echo     $x=$_.Exception; if($x.InnerException){$x=$x.InnerException}; $lw=$x.GetType().Name; $mine=@($own ^| Where-Object {$e.StartsWith($_,[StringComparison]::OrdinalIgnoreCase)}).Count >> "%PSRUN%"
echo     if(-not $adm -and $mine -eq 0){ $deferred+=$e }else{ $unread+=($e+' - '+$lw) } >> "%PSRUN%"
echo     continue >> "%PSRUN%"
echo   } >> "%PSRUN%"
echo   if($names -contains $leaf){ $hits+=($e+' - its folder lists it, but it could not be opened by name: '+$why) } >> "%PSRUN%"
echo } >> "%PSRUN%"
echo if($paths.Count -eq 0){'[WARNING] Staging file IOC match NOT performed -- ioc_file_paths.txt is missing or holds no entries.'; New-Item "$env:TEMP\dz_iochit_18d_gap.txt" -Force ^| Out-Null}else{ >> "%PSRUN%"
echo   if($hits.Count -gt 0){'[CRITICAL] Known malware staging files found:'; $hits; '[ACTION] Quarantine these files immediately.'; New-Item "$env:TEMP\dz_iochit_18d.txt" -Force ^| Out-Null} >> "%PSRUN%"
echo   if($unread.Count -gt 0){'[WARNING] Staging file IOC match NOT performed in full -- '+$unread.Count+' of '+$paths.Count+' path(s) could not be checked, so a staging file there would go unseen: '+((@($unread) ^| Select-Object -First 5) -join '; ')+$(if($unread.Count -gt 5){'; and '+($unread.Count-5)+' more'}else{'.'}); New-Item "$env:TEMP\dz_iochit_18d_unread.txt" -Force ^| Out-Null} >> "%PSRUN%"
echo   if($deferred.Count -gt 0){'[DEFERRED - ADMIN REQUIRED] '+$deferred.Count+' staging path(s) are in folders a standard-user token cannot list: '+((@($deferred) ^| Select-Object -First 5) -join '; ')+' -- re-run as administrator to check them.'; Set-Content -LiteralPath (Join-Path $env:TEMP 'dz_iochit_18d_deferred.txt') -Value 1 -Encoding ASCII} >> "%PSRUN%"
echo   if($hits.Count -eq 0 -and $unread.Count -eq 0){ if($deferred.Count -gt 0){'[OK] No known malware staging files among the '+($paths.Count-$deferred.Count)+' of '+$paths.Count+' path(s) this token can check.'}else{'[OK] No known malware staging files found ('+$paths.Count+' path(s) checked).'} } >> "%PSRUN%"
echo } >> "%PSRUN%"
echo New-Item "$env:TEMP\dz_iochit_18d_done.txt" -Force ^| Out-Null >> "%PSRUN%"
del "%TEMP%\dz_iochit_18d.txt" 2>nul
del "%TEMP%\dz_iochit_18d_unread.txt" 2>nul
del "%TEMP%\dz_iochit_18d_deferred.txt" 2>nul
del "%TEMP%\dz_iochit_18d_gap.txt" 2>nul
del "%TEMP%\dz_iochit_18d_done.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_iochit_18d.txt" (
    set /a IOC_HITS+=1
    call :dz_finding CRITICAL 18 T1074 "Known malware staging files found"
    del "%TEMP%\dz_iochit_18d.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18d_gap.txt" (
    call :dz_finding WARNING 18 T1074 "Staging file IOC match NOT performed - list unreadable or empty"
    del "%TEMP%\dz_iochit_18d_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_iochit_18d_done.txt" (
    echo [WARNING] Staging file IOC match NOT performed -- its PowerShell check stopped before reaching a verdict; the error is above.>> "%REPORT%"
    call :dz_finding WARNING 18 T1074 "Staging file IOC match NOT performed - the check stopped before a verdict"
)
del "%TEMP%\dz_iochit_18d_done.txt" 2>nul
if exist "%TEMP%\dz_iochit_18d_unread.txt" (
    call :dz_finding WARNING 18 T1074 "Staging file IOC match NOT performed in full - a listed path could not be checked"
    del "%TEMP%\dz_iochit_18d_unread.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18d_deferred.txt" (
    set "_18DDEF=0"
    set /p _18DDEF=<"%TEMP%\dz_iochit_18d_deferred.txt"
    set /a DEFERRED_COUNT+=!_18DDEF!
    del "%TEMP%\dz_iochit_18d_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- [18e] Scheduled Task IOC Match --->> "%REPORT%"
echo  Command: powershell -Command "$f = @(Get-Content '%IOCDIR:'=''%\ioc_scheduled_tasks.txt' | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') } | ForEach-Object { $_.Trim().ToLower() }); Get-ScheduledTask | ForEach-Object { $t = ([string]$_.TaskPath).TrimEnd('\') + '\' + $_.TaskName; $a = @($_.Actions | ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join '; '; $l = ($t + '  ' + $a).ToLower(); if (@($f | Where-Object { $l.Contains($_) }).Count) { $t + '  ' + $a } }">> "%REPORT%"
echo  Matching scheduled task NAMES and ACTIONS against ioc_scheduled_tasks.txt>> "%REPORT%"
:: Get-ScheduledTask, not schtasks /query /fo CSV. schtasks takes its column
:: names from its language resources, so on a non-English Windows TaskName
:: and "Task To Run" did not exist, nothing was compared, and 18e printed
:: [OK]. Its CSV also cuts "Task To Run" at about 261 characters, so an IOC
:: later in a long command line was never seen. The task's full path and every
:: action's Execute and Arguments are properties, the same in every language.
echo $iocFile = Join-Path $env:IOCDIR 'ioc_scheduled_tasks.txt' > "%PSRUN%"
echo $patterns = if (Test-Path $iocFile) { Get-Content $iocFile ^| Where-Object {$_.Trim() -and $_ -notmatch '^^\s*#'} } >> "%PSRUN%"
echo $adm=$false; try{ $adm=(New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.SecurityIdentifier]'S-1-5-32-544') }catch{} >> "%PSRUN%"
echo $tasks=@(); $terr=''; $refused=$false >> "%PSRUN%"
echo try { $tasks = @(Get-ScheduledTask -ErrorAction Stop ^| ForEach-Object { [pscustomobject]@{ Task = ([string]$_.TaskPath).TrimEnd('\') + '\' + [string]$_.TaskName; Action = (@($_.Actions ^| ForEach-Object { ([string]$_.Execute + ' ' + [string]$_.Arguments).Trim() }) -join '; ') } }) } catch { $terr = (($_.Exception.GetType().Name + ': ' + $_.Exception.Message) -replace '[\r\n]+', ' '); $x = $_.Exception; while ($x) { if ($x -is [System.UnauthorizedAccessException] -or [int]$x.HResult -eq -2147024891) { $refused = $true }; if ($x.GetType().FullName -eq 'Microsoft.Management.Infrastructure.CimException') { try { if ([string]$x.NativeErrorCode -eq 'AccessDenied') { $refused = $true } } catch {} }; $x = $x.InnerException } } >> "%PSRUN%"
echo if (-not $patterns) { '[WARNING] Scheduled task IOC match NOT performed -- ioc_scheduled_tasks.txt is missing or holds no entries.'; New-Item "$env:TEMP\dz_iochit_18e_gap.txt" -Force ^| Out-Null } elseif ($terr -and $refused -and -not $adm) { '[DEFERRED - ADMIN REQUIRED] Scheduled task IOC match: this token was refused the task list (' + $terr + ') -- re-run as administrator to check it.'; Set-Content -LiteralPath (Join-Path $env:TEMP 'dz_iochit_18e_deferred.txt') -Value 1 -Encoding ASCII } elseif ($terr) { '[WARNING] Scheduled task IOC match NOT performed -- the task list could not be read (' + $terr + ').'; New-Item "$env:TEMP\dz_iochit_18e_gap.txt" -Force ^| Out-Null } elseif ($tasks.Count -eq 0) { '[WARNING] Scheduled task IOC match NOT performed -- Get-ScheduledTask listed no tasks.'; New-Item "$env:TEMP\dz_iochit_18e_gap.txt" -Force ^| Out-Null } else { $hits = @(); foreach ($p in $patterns) { $rx = [regex]::Escape($p.Trim()); $hits += $tasks ^| Where-Object { ($_.Task -match $rx) -or ($_.Action -match $rx) } }; $hits = @($hits ^| Sort-Object Task,Action -Unique); if ($hits.Count -gt 0) { $hits ^| Format-List Task,Action; '[WARNING] Scheduled task IOC matches found.'; New-Item "$env:TEMP\dz_iochit_18e.txt" -Force ^| Out-Null } else { '[OK] No scheduled task IOC matches among the ' + $tasks.Count + ' task(s) read' + $(if ($adm) { '.' } else { '; a standard-user token is shown only the tasks it may read, so this covers those.' }) } } >> "%PSRUN%"
echo New-Item "$env:TEMP\dz_iochit_18e_done.txt" -Force ^| Out-Null >> "%PSRUN%"
del "%TEMP%\dz_iochit_18e.txt" 2>nul
del "%TEMP%\dz_iochit_18e_deferred.txt" 2>nul
del "%TEMP%\dz_iochit_18e_gap.txt" 2>nul
del "%TEMP%\dz_iochit_18e_done.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_iochit_18e.txt" (
    set /a IOC_HITS+=1
    call :dz_finding WARNING 18 T1053 "Scheduled task IOC match"
    del "%TEMP%\dz_iochit_18e.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18e_gap.txt" (
    call :dz_finding WARNING 18 T1053 "Scheduled task IOC match NOT performed - list unreadable or empty, or tasks not enumerable"
    del "%TEMP%\dz_iochit_18e_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_iochit_18e_done.txt" (
    echo [WARNING] Scheduled task IOC match NOT performed -- its PowerShell check stopped before reaching a verdict; the error is above.>> "%REPORT%"
    call :dz_finding WARNING 18 T1053 "Scheduled task IOC match NOT performed - the check stopped before a verdict"
)
del "%TEMP%\dz_iochit_18e_done.txt" 2>nul
if exist "%TEMP%\dz_iochit_18e_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_iochit_18e_deferred.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- [18f] DNS Cache C2 Domain Match --->> "%REPORT%"
echo  Command: powershell -Command "$f = @(Get-Content '%IOCDIR:'=''%\ioc_domains.txt' | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') } | ForEach-Object { $_.Trim().ToLower() }); Get-DnsClientCache | Where-Object { $e = ([string]$_.Entry + ' ' + [string]$_.Data).ToLower(); @($f | Where-Object { $e.Contains($_) }).Count }">> "%REPORT%"
echo  Matching DNS cache against ioc_domains.txt>> "%REPORT%"
:: Capture the cache to a temp file first: a failed/denied ipconfig used to
:: feed findstr nothing and print [OK], hiding the failure. Empty file ->
:: a raised NOT-performed gap instead.
ipconfig /displaydns > "%TEMP%\dz_dns18f.tmp" 2>nul
set "_ENUM18F="
for %%z in ("%TEMP%\dz_dns18f.tmp") do if %%~zz GTR 0 set "_ENUM18F=1"
if defined _ENUM18F goto :sec18f_match
echo [WARNING] C2 domain IOC match NOT performed -- ipconfig /displaydns printed nothing, so the DNS cache could not be read.>> "%REPORT%"
call :dz_finding WARNING 18 T1071.004 "C2 domain IOC match NOT performed - DNS cache not readable"
goto :sec18f_done
:sec18f_match
:: ipconfig prints its banner even when it cannot show the cache (the DNS
:: Client service stopped), so a non-empty file proves nothing. Every cached
:: record has a dashed underline, in every language: none means the cache
:: was empty or not shown, never "no C2 domain matched".
findstr /c:"----------" "%TEMP%\dz_dns18f.tmp" >nul 2>&1
if not errorlevel 1 goto :sec18f_records
sc query Dnscache 2>nul | findstr /c:"RUNNING" >nul 2>&1
if not errorlevel 1 goto :sec18f_empty
echo [WARNING] C2 domain IOC match NOT performed -- the DNS Client service is not running, so the DNS cache could not be read.>> "%REPORT%"
call :dz_finding WARNING 18 T1071.004 "C2 domain IOC match NOT performed - DNS Client service not running"
goto :sec18f_done
:sec18f_empty
echo [SKIPPED] The DNS cache holds no records -- C2 domain match NOT performed; nothing was resolved recently.>> "%REPORT%"
goto :sec18f_done
:sec18f_records
:: select_lines for the reasons given at 18a. A missing ioc_domains.txt
:: (only ioc_processes.txt is checked above) is exit 2 here: NOT performed.
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_dns18f.tmp" -PatternFile "%IOCDIR%\ioc_domains.txt">> "%REPORT%" 2>&1
set "_SEL18F=!errorlevel!"
if "!_SEL18F!"=="0" goto :sec18f_hit
if "!_SEL18F!"=="1" goto :sec18f_clean
echo [WARNING] C2 domain IOC match NOT performed -- ioc_domains.txt could not be read or holds no entries, or the snapshot matched against it could not be read; select_lines exit !_SEL18F!.>> "%REPORT%"
call :dz_finding WARNING 18 T1071.004 "C2 domain IOC match NOT performed - list unreadable or empty"
goto :sec18f_done
:sec18f_hit
echo [WARNING] C2 domain IOC matches found in DNS cache above.>> "%REPORT%"
set /a IOC_HITS+=1
call :dz_finding WARNING 18 T1071.004 "C2 domain IOC match in DNS cache"
goto :sec18f_done
:sec18f_clean
echo [OK] No C2 domain IOC matches in DNS cache.>> "%REPORT%"
:sec18f_done
set "_SEL18F="
set "_ENUM18F="
del "%TEMP%\dz_dns18f.tmp" 2>nul

echo.>> "%REPORT%"
echo --- [18g] LOLBin Command-Line Pattern Match --->> "%REPORT%"
echo  Command: powershell -Command "$f = @(Get-Content '%IOCDIR:'=''%\ioc_lolbins.txt' | Where-Object { $_.Trim() -and -not $_.TrimStart().StartsWith('#') } | ForEach-Object { $_.Trim().ToLower() }); Get-CimInstance Win32_Process | Where-Object { $l = ($_.Name + '  ' + $_.CommandLine).ToLower(); @($f | Where-Object { $l.Contains($_) }).Count } | Select-Object Name, ProcessId, CommandLine">> "%REPORT%"
echo  Matching process command lines against ioc_lolbins.txt>> "%REPORT%"
:: wmic was removed in Windows 11 24H2+; the old wmic enumeration silently
:: produced an empty temp file there and select_lines reported no matches,
:: so LOLBin abuse went undetected while the report said [OK]. Enumerate via
:: CIM and raise a NOT-performed gap when the enumeration itself fails.
:: The same snapshot tool as 18a, for command lines: a standard-user token is
:: not shown the command line of another account's or an elevated process.
del "%TEMP%\dz_evt.tmp" 2>nul
del "%TEMP%\dz_proc18g_scope.txt" 2>nul
del "%TEMP%\dz_proc18g_deferred.txt" 2>nul
if exist "%SCRIPT_DIR%tools\ioc_proc_snapshot.ps1" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ioc_proc_snapshot.ps1" -Field CommandLine -OutFile "%TEMP%\dz_evt.tmp" -ScopeFile "%TEMP%\dz_proc18g_scope.txt" -DeferredFile "%TEMP%\dz_proc18g_deferred.txt" 2>nul
set "_ENUM18G="
if exist "%TEMP%\dz_evt.tmp" for %%z in ("%TEMP%\dz_evt.tmp") do if %%~zz GTR 100 set "_ENUM18G=1"
if defined _ENUM18G goto :sec18g_match
echo [WARNING] LOLBin pattern match NOT performed -- process command lines could not be listed.>> "%REPORT%"
call :dz_finding WARNING 18 T1059 "LOLBin pattern match NOT performed - command lines not enumerable"
del "%TEMP%\dz_evt.tmp" 2>nul
goto :sec18g_done
:sec18g_match
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" -PatternFile "%IOCDIR%\ioc_lolbins.txt">> "%REPORT%" 2>&1
:: Capture select_lines's exit before del overwrites errorlevel: 0 = at least
:: one match emitted, 1 = none, 2 = it had no patterns (the list missing or
:: only comments) -- which used to read [OK] here.
set "_SELECT_EXIT=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
if "!_SELECT_EXIT!"=="0" goto :sec18g_hit
if "!_SELECT_EXIT!"=="1" goto :sec18g_clean
echo [WARNING] LOLBin pattern match NOT performed -- ioc_lolbins.txt could not be read or holds no entries, or the snapshot matched against it could not be read; select_lines exit !_SELECT_EXIT!.>> "%REPORT%"
call :dz_finding WARNING 18 T1059 "LOLBin pattern match NOT performed - list unreadable or empty"
goto :sec18g_done
:sec18g_hit
echo [CRITICAL] LOLBin abuse patterns detected in running processes.>> "%REPORT%"
set /a IOC_HITS+=1
call :dz_finding CRITICAL 18 T1059 "LOLBin abuse patterns detected in running processes"
goto :sec18g_done
:sec18g_clean
echo [OK] No LOLBin abuse patterns in running processes.>> "%REPORT%"
:sec18g_done
if exist "%TEMP%\dz_proc18g_scope.txt" type "%TEMP%\dz_proc18g_scope.txt">> "%REPORT%"
if exist "%TEMP%\dz_proc18g_deferred.txt" set /a DEFERRED_COUNT+=1
del "%TEMP%\dz_proc18g_scope.txt" 2>nul
del "%TEMP%\dz_proc18g_deferred.txt" 2>nul
set "_ENUM18G="

echo.>> "%REPORT%"
echo --- [18h] Registry IOC Check --->> "%REPORT%"
echo  Command: powershell -Command "(Get-Item -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run' -EA Stop).GetValueNames()"   [one key from ioc_registry.txt; each entry is read this way]>> "%REPORT%"
echo  Checking suspicious registry keys from ioc_registry.txt>> "%REPORT%"
echo $iocFile = Join-Path $env:IOCDIR 'ioc_registry.txt' > "%PSRUN%"
echo $lines=@(if(Test-Path $iocFile){Get-Content $iocFile ^| Where-Object {$_.Trim() -and $_ -notmatch '^^\s*#'}}) >> "%PSRUN%"
echo $hits=@(); $unread=@() >> "%PSRUN%"
echo foreach($line in $lines){ >> "%PSRUN%"
echo   $parts=$line.Split('^|'); $keyPath=$parts[0].Trim(); $valName=if($parts.Count -gt 1){$parts[1].Trim()}else{$null}; $badVal=if($parts.Count -gt 2){$parts[2].Trim()}else{$null} >> "%PSRUN%"
echo   $label=if($valName){$keyPath+'\'+$valName}else{$keyPath} >> "%PSRUN%"
echo   if($keyPath -notmatch '^^(HKLM^|HKCU)\\'){$unread+=($label+' - the entry must start HKLM\ or HKCU\'); continue} >> "%PSRUN%"
echo   $psPath=$keyPath -replace '^^HKLM\\','HKLM:\' -replace '^^HKCU\\','HKCU:\' >> "%PSRUN%"
echo   $k=$null >> "%PSRUN%"
echo   try{ $k=Get-Item -LiteralPath $psPath -EA Stop }catch{ >> "%PSRUN%"
echo     if($_.Exception -is [System.Management.Automation.ItemNotFoundException]){continue} >> "%PSRUN%"
echo     $unread+=($label+' - '+$_.Exception.GetType().Name) >> "%PSRUN%"
echo     continue >> "%PSRUN%"
echo   } >> "%PSRUN%"
echo   try{ >> "%PSRUN%"
echo     if($valName){ if(@($k.GetValueNames()) -contains $valName){$cur=[string]$k.GetValue($valName); if($badVal){if($cur -eq $badVal){$hits+="$keyPath\$valName = $cur"}}else{$hits+="$keyPath\$valName = $cur"}} } >> "%PSRUN%"
echo     else{ $n=$k.ValueCount+$k.SubKeyCount; if($n -gt 0){$hits+="$keyPath [EXISTS, $n entr(ies)]"} } >> "%PSRUN%"
echo   }catch{ $unread+=($label+' - '+$_.Exception.GetType().Name) } >> "%PSRUN%"
echo } >> "%PSRUN%"
echo if($lines.Count -eq 0){'[WARNING] Registry IOC match NOT performed -- ioc_registry.txt is missing or holds no entries.'; New-Item "$env:TEMP\dz_iochit_18h_gap.txt" -Force ^| Out-Null}else{ >> "%PSRUN%"
echo   if($hits.Count -gt 0){'[WARNING] Suspicious registry IOCs found:'; $hits; New-Item "$env:TEMP\dz_iochit_18h.txt" -Force ^| Out-Null} >> "%PSRUN%"
echo   if($unread.Count -gt 0){'[WARNING] Registry IOC match NOT performed in full -- '+$unread.Count+' of '+$lines.Count+' entr(ies) could not be read, so a match there would go unseen: '+((@($unread) ^| Select-Object -First 5) -join '; ')+$(if($unread.Count -gt 5){'; and '+($unread.Count-5)+' more'}else{'.'}); New-Item "$env:TEMP\dz_iochit_18h_unread.txt" -Force ^| Out-Null} >> "%PSRUN%"
echo   if($hits.Count -eq 0 -and $unread.Count -eq 0){'[OK] No suspicious registry IOC matches.'} >> "%PSRUN%"
echo } >> "%PSRUN%"
echo New-Item "$env:TEMP\dz_iochit_18h_done.txt" -Force ^| Out-Null >> "%PSRUN%"
del "%TEMP%\dz_iochit_18h.txt" 2>nul
del "%TEMP%\dz_iochit_18h_unread.txt" 2>nul
del "%TEMP%\dz_iochit_18h_gap.txt" 2>nul
del "%TEMP%\dz_iochit_18h_done.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_iochit_18h.txt" (
    set /a IOC_HITS+=1
    call :dz_finding WARNING 18 T1112 "Registry IOC match"
    del "%TEMP%\dz_iochit_18h.txt" 2>nul
)
if exist "%TEMP%\dz_iochit_18h_gap.txt" (
    call :dz_finding WARNING 18 T1112 "Registry IOC match NOT performed - list unreadable or empty"
    del "%TEMP%\dz_iochit_18h_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_iochit_18h_done.txt" (
    echo [WARNING] Registry IOC match NOT performed -- its PowerShell check stopped before reaching a verdict; the error is above.>> "%REPORT%"
    call :dz_finding WARNING 18 T1112 "Registry IOC match NOT performed - the check stopped before a verdict"
)
del "%TEMP%\dz_iochit_18h_done.txt" 2>nul
if exist "%TEMP%\dz_iochit_18h_unread.txt" (
    rem A key that could not be read is its own row, beside a match or alone.
    call :dz_finding WARNING 18 T1112 "Registry IOC match NOT performed in full - registry keys could not be read"
    del "%TEMP%\dz_iochit_18h_unread.txt" 2>nul
)

echo.>> "%REPORT%"
echo --- [18i] TTP Coverage Summary --->> "%REPORT%"
echo  Command: findstr /v /c:"#" "%IOCDIR%\ttp_manifest.txt" ^| findstr /v /r "^$">> "%REPORT%"
echo  MITRE ATT^&CK techniques covered by this audit:>> "%REPORT%"
if exist "%IOCDIR%\ttp_manifest.txt" (
    findstr /v /c:"#" "%IOCDIR%\ttp_manifest.txt" | findstr /v /r "^$">> "%REPORT%" 2>&1
) else (
    echo  [INFO] ttp_manifest.txt not found.>> "%REPORT%"
)

if "%VT_CHECK%"=="1" (
    echo.>> "%REPORT%"
    echo --- [18j] VirusTotal File Hash Reputation --->> "%REPORT%"
    echo  Command: powershell -File tools\vt_check.ps1>> "%REPORT%"
    echo  Querying VirusTotal for SHA256 hashes of priority candidate files.>> "%REPORT%"
    echo  Source: https://docs.virustotal.com/reference/file-info ^| API key from %%USERPROFILE%%\.vt_token>> "%REPORT%"
    echo  NOTE: only file hashes are submitted; file contents are never uploaded.>> "%REPORT%"
    if exist "%SCRIPT_DIR%tools\vt_check.ps1" (
        rem Clear any marker left by an INTERRUPTED earlier -vt run. Without
        rem this, a run killed between vt_check.ps1 writing the marker and the
        rem del below leaves the file behind, and the next -vt run raises a
        rem "VirusTotal-flagged file" finding with nothing in the report to
        rem support it. Every other IOC marker already deletes before its
        rem producer runs; these two were the exceptions.
        del "%TEMP%\dz_iochit_18j.txt" 2>nul
        del "%TEMP%\dz_iochit_18j_gap.txt" 2>nul
        "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\vt_check.ps1">> "%REPORT%" 2>&1
        rem CRITICAL, as the tool prints it: the row was WARNING, so the ledger
        rem graded a VirusTotal-flagged file lower than the report did.
        if exist "%TEMP%\dz_iochit_18j.txt" (
            set /a IOC_HITS+=1
            call :dz_finding CRITICAL 18 T1105 "VirusTotal-flagged file"
            del "%TEMP%\dz_iochit_18j.txt" 2>nul
        )
        rem A lookup that failed, a rate limit or a missing key: not looked up.
        if exist "%TEMP%\dz_iochit_18j_deferred.txt" (
            set /a DEFERRED_COUNT+=1
            del "%TEMP%\dz_iochit_18j_deferred.txt" 2>nul
        )
        if exist "%TEMP%\dz_iochit_18j_gap.txt" (
            call :dz_finding WARNING 18 T1105 "VirusTotal file check NOT performed in full - candidate files were not looked up"
            del "%TEMP%\dz_iochit_18j_gap.txt" 2>nul
        )
    ) else (
        echo  [WARNING] VirusTotal file check NOT performed -- tools\vt_check.ps1 not found.>> "%REPORT%"
        call :dz_finding WARNING 18 T1105 "VirusTotal file check NOT performed - tools\vt_check.ps1 missing"
    )
)

if "%VT_CHECK%"=="1" (
    echo.>> "%REPORT%"
    echo --- [18l] VirusTotal IP Reputation --->> "%REPORT%"
    echo  Command: powershell -File tools\vt_ip_check.ps1>> "%REPORT%"
    echo  Querying VirusTotal for active TCP remote endpoints ^(public IPs only^).>> "%REPORT%"
    echo  Source: https://docs.virustotal.com/reference/ip-info ^| API key from %%USERPROFILE%%\.vt_token>> "%REPORT%"
    echo  NOTE: only IP literals are submitted; connection metadata is never sent.>> "%REPORT%"
    if exist "%SCRIPT_DIR%tools\vt_ip_check.ps1" (
        rem Clear a marker left by an interrupted earlier -vt run -- see the
        rem note on the 18j marker above.
        del "%TEMP%\dz_iochit_18l.txt" 2>nul
        del "%TEMP%\dz_iochit_18l_gap.txt" 2>nul
        "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\vt_ip_check.ps1">> "%REPORT%" 2>&1
        rem CRITICAL, as the tool prints it; see the 18j row above.
        if exist "%TEMP%\dz_iochit_18l.txt" (
            set /a IOC_HITS+=1
            call :dz_finding CRITICAL 18 T1071 "VirusTotal-flagged remote IP"
            del "%TEMP%\dz_iochit_18l.txt" 2>nul
        )
        if exist "%TEMP%\dz_iochit_18l_gap.txt" (
            call :dz_finding WARNING 18 T1071 "VirusTotal IP check NOT performed in full - remote endpoints were not looked up"
            del "%TEMP%\dz_iochit_18l_gap.txt" 2>nul
        )
    ) else (
        echo  [WARNING] VirusTotal IP check NOT performed -- tools\vt_ip_check.ps1 not found.>> "%REPORT%"
        call :dz_finding WARNING 18 T1071 "VirusTotal IP check NOT performed - tools\vt_ip_check.ps1 missing"
    )
)

:: Section 18k: local SHA256 hash matching against ioc_hashes.txt.
:: Always-on (offline-only, no rate limit, no API key, no network).
:: Complements 18j (-vt) which does network reputation lookups.
echo.>> "%REPORT%"
echo --- [18k] Local Hash IOC Match (ioc_hashes.txt) --->> "%REPORT%"
echo  Command: powershell -File tools\ioc_hash_check.ps1>> "%REPORT%"
echo  Hashing priority files on disk and matching SHA256 against ioc_hashes.txt.>> "%REPORT%"
echo  No network calls; complements [18j] -vt VirusTotal lookup.>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\ioc_hash_check.ps1" (
    if exist "%IOCDIR%\ioc_hashes.txt" (
        del "%TEMP%\dz_iochit_18k.txt" 2>nul
        del "%TEMP%\dz_iochit_18k_gap.txt" 2>nul
        del "%TEMP%\dz_iochit_18k_deferred.txt" 2>nul
        "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ioc_hash_check.ps1" -IocFile "%IOCDIR%\ioc_hashes.txt" >> "%REPORT%" 2>&1
        if exist "%TEMP%\dz_iochit_18k.txt" (
            set /a IOC_HITS+=1
            rem CRITICAL, as ioc_hash_check prints it: a file on disk with a known-bad
            rem SHA256. Raised WARNING it ended the run at exit 2 beside a printed
            rem [CRITICAL] line, and the ledger-divergence alarm fired.
            call :dz_finding CRITICAL 18 T1105 "File hash IOC match"
            del "%TEMP%\dz_iochit_18k.txt" 2>nul
        )
        if exist "%TEMP%\dz_iochit_18k_gap.txt" (
            call :dz_finding WARNING 18 T1105 "File hash IOC match NOT performed - the list, a priority folder or a file could not be read"
            del "%TEMP%\dz_iochit_18k_gap.txt" 2>nul
        )
        if exist "%TEMP%\dz_iochit_18k_deferred.txt" (
            set /a DEFERRED_COUNT+=1
            del "%TEMP%\dz_iochit_18k_deferred.txt" 2>nul
        )
    ) else (
        rem !IOCDIR!, not the percent form: a parenthesis in the path would end this block.
        echo [WARNING] File hash IOC match NOT performed -- !IOCDIR!\ioc_hashes.txt not found.>> "%REPORT%"
        call :dz_finding WARNING 18 T1105 "File hash IOC match NOT performed - list not found"
    )
) else (
    echo [WARNING] File hash IOC match NOT performed -- tools\ioc_hash_check.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING 18 T1105 "File hash IOC match NOT performed - tool missing"
)

echo.>> "%REPORT%"
echo --- [18 SUMMARY] IOC Sweep Results --->> "%REPORT%"
del "%TEMP%\dz_iocgaps.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\count_gaps.ps1" -Report "%REPORT%" -FromByte %IOC_FROM% -StateFile "%TEMP%\dz_iocgaps.txt" >nul 2>&1
set "IOC_GAPS=-1"
if exist "%TEMP%\dz_iocgaps.txt" set /p IOC_GAPS=<"%TEMP%\dz_iocgaps.txt"
del "%TEMP%\dz_iocgaps.txt" 2>nul
if not "!IOC_HITS!"=="0" goto :sec18_sum_hits
if "!IOC_GAPS!"=="0" (
    echo [OK] No threat indicator matches found across all IOC categories.>> "%REPORT%"
    goto :sec18_sum_done
)
if "!IOC_GAPS!"=="-1" (
    echo [INFO] No threat indicator matches in the categories checked; how many could not run is unknown -- this is not an all-clear.>> "%REPORT%"
    goto :sec18_sum_done
)
echo [INFO] No threat indicator matches in the categories checked, but !IOC_GAPS! check^(s^) above could NOT run -- this is not an all-clear.>> "%REPORT%"
goto :sec18_sum_done
:sec18_sum_hits
:: A tally, not a finding: every category above already raised its own ledger
:: row. Tagging the tally WARNING made a reader count one more finding than the
:: tool did (standard-user field run 2026-09-24). It printed nothing at all
:: from PR #241 to the next one: the goto rewrite left it behind an
:: IOC_HITS==0 test, which is never true on this branch.
echo [INFO] !IOC_HITS! IOC category matches found. Review [WARNING] and [CRITICAL] entries above.>> "%REPORT%"
if "!IOC_GAPS!"=="-1" echo [INFO] How many checks above could not run is unknown, so a category without a match is not cleared.>> "%REPORT%"
if not "!IOC_GAPS!"=="-1" if not "!IOC_GAPS!"=="0" echo [INFO] !IOC_GAPS! check^(s^) above could NOT run, so a category without a match is not cleared.>> "%REPORT%"
:sec18_sum_done
echo.>> "%REPORT%"

:: Entry point for the inline CTI checks. Reached either by falling through
:: from the IOC-file sweep above (normal flow) or by `goto :sec18_ctilive`
:: in the no-IOC-files-found path. Both flows land here so the inline checks
:: always run regardless of IOC file availability.
:sec18_ctilive
:: --- [CTI] Sliver / Havoc / Brute Ratel Named Pipes (next-gen C2) ---
echo.>> "%REPORT%"
echo --- [CTI] Sliver / Havoc / Brute Ratel C2 Named Pipes --->> "%REPORT%"
echo  Command: powershell -File tools\named_pipe_check.ps1 -Set NextGenC2>> "%REPORT%"
del "%TEMP%\dz_pipes_c2_hit.txt" 2>nul
del "%TEMP%\dz_pipes_c2_gap.txt" 2>nul
del "%TEMP%\dz_pipes_c2_state.txt" 2>nul
if exist "%SCRIPT_DIR%tools\named_pipe_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\named_pipe_check.ps1" -Set NextGenC2>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\named_pipe_check.ps1 not found -- NextGenC2 named-pipe check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1071 "Sliver/Havoc/Brute Ratel named-pipe check NOT performed - tool missing"
)
if exist "%TEMP%\dz_pipes_c2_hit.txt" (
    call :dz_finding WARNING 18 T1071 "Sliver/Havoc/Brute Ratel named pipe IOC"
    del "%TEMP%\dz_pipes_c2_hit.txt" 2>nul
)
if exist "%TEMP%\dz_pipes_c2_gap.txt" (
    rem A gap is its own row: the pipe list could not be read.
    call :dz_finding WARNING 18 T1071 "Sliver/Havoc/Brute Ratel named-pipe check NOT performed - the pipe list could not be read"
    del "%TEMP%\dz_pipes_c2_gap.txt" 2>nul
)
set "_PC2ST="
if exist "%TEMP%\dz_pipes_c2_state.txt" set /p _PC2ST=<"%TEMP%\dz_pipes_c2_state.txt"
del "%TEMP%\dz_pipes_c2_state.txt" 2>nul
set "_PC2OK="
if defined _PC2ST if "!_PC2ST:~0,3!"=="c2=" set "_PC2OK=1"
if not defined _PC2OK if exist "%SCRIPT_DIR%tools\named_pipe_check.ps1" (
    echo [WARNING] Sliver/Havoc/Brute Ratel named-pipe check produced no verdict -- NOT performed: tools\named_pipe_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 18 T1071 "Sliver/Havoc/Brute Ratel named-pipe check produced no verdict - NOT performed"
)

:: --- [CTI] DLL Search Order Hijacking (T1574.001) ---
echo.>> "%REPORT%"
echo --- [CTI][T1574.001] DLL Search Order Hijacking - Suspicious DLLs in System Paths --->> "%REPORT%"
del "%TEMP%\dz_sysdll_hit.txt" 2>nul
del "%TEMP%\dz_sysdll_gap.txt" 2>nul
del "%TEMP%\dz_sysdll_done.txt" 2>nul
echo  Command: powershell -File tools\system_dll_sig_check.ps1   [version.dll, winhttp.dll, dbghelp.dll and six more in System32, SysWOW64 and both Program Files roots]>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\system_dll_sig_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\system_dll_sig_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\system_dll_sig_check.ps1 not found -- system-path DLL signature check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1574.001 "System-path DLL signature check NOT performed - tool missing"
)
if exist "%TEMP%\dz_sysdll_hit.txt" (
    call :dz_finding WARNING 18 T1574.001 "Unsigned or suspicious DLLs in system paths"
    del "%TEMP%\dz_sysdll_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sysdll_gap.txt" (
    call :dz_finding WARNING 18 T1574.001 "System-path DLL signature check NOT performed - a signature or folder could not be read"
    del "%TEMP%\dz_sysdll_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_sysdll_done.txt" if exist "%SCRIPT_DIR%tools\system_dll_sig_check.ps1" (
    echo [WARNING] System-path DLL signature check produced no verdict -- NOT performed: tools\system_dll_sig_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1574.001 "System-path DLL signature check produced no verdict - NOT performed"
)
del "%TEMP%\dz_sysdll_done.txt" 2>nul

:: --- [CTI] LOLBin Download/Execute Chains (T1105+T1059) ---
echo.>> "%REPORT%"
echo --- [CTI][T1105+T1059] LOLBin Download Cradles in Event 4688 (last 24h) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:1000 /rd:true /f:text ^| select_lines.ps1 "bitsadmin" "certutil -urlcache" "curl " "wget" "Invoke-WebRequest" "Start-BitsTransfer" "desktopimgdownldr" "esentutl">> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4688) and TimeCreated[@SystemTime>='%WEVT_24H_AGO%']]]" /c:1000 /rd:true /f:text > "%TEMP%\dz_evt.tmp" 2>nul
set "_WEV=!errorlevel!"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" -ExcludeAuditEsentutl "bitsadmin" "certutil -urlcache" "curl " "wget" "Invoke-WebRequest" "Start-BitsTransfer" "desktopimgdownldr" "esentutl">> "%REPORT%" 2>&1
set "_SEL=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
call :dz_evt_verdict 18 T1105 list "Download-cradle listing (Event 4688)"

:: --- [CTI] AMSI Bypass Artifacts in PowerShell Logs (T1562.001) ---
echo.>> "%REPORT%"
echo --- [CTI][T1562.001] AMSI Bypass Patterns in PowerShell Event 4104 --->> "%REPORT%"
del "%TEMP%\dz_amsiev_hit.txt" 2>nul
del "%TEMP%\dz_amsiev_gap.txt" 2>nul
del "%TEMP%\dz_amsiev_deferred.txt" 2>nul
del "%TEMP%\dz_amsiev_done.txt" 2>nul
echo  Command: powershell -File tools\event_scan_check.ps1 -Check AmsiBypass>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check AmsiBypass -SblState "%SBL_STATE%">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\event_scan_check.ps1 not found -- AMSI-bypass check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1562.001 "AMSI-bypass check NOT performed - tool missing"
)
if exist "%TEMP%\dz_amsiev_hit.txt" (
    call :dz_finding WARNING 18 T1562.001 "AMSI bypass patterns in PowerShell Script Block logs"
    del "%TEMP%\dz_amsiev_hit.txt" 2>nul
)
if exist "%TEMP%\dz_amsiev_gap.txt" (
    call :dz_finding WARNING 18 T1562.001 "AMSI-bypass check NOT performed - the PowerShell log could not be read"
    del "%TEMP%\dz_amsiev_gap.txt" 2>nul
)
if exist "%TEMP%\dz_amsiev_deferred.txt" (
    set "_AMDEF=0"
    set /p _AMDEF=<"%TEMP%\dz_amsiev_deferred.txt"
    set /a DEFERRED_COUNT+=!_AMDEF!
    del "%TEMP%\dz_amsiev_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_amsiev_done.txt" if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] AMSI-bypass check produced no verdict -- NOT performed: tools\event_scan_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1562.001 "AMSI-bypass check produced no verdict - NOT performed"
)
del "%TEMP%\dz_amsiev_done.txt" 2>nul

:: --- [CTI] Credential Access via DPAPI (T1555.003 / T1555.004) ---
echo.>> "%REPORT%"
echo --- [CTI][T1555.003] Browser Credential Store Access (DPAPI) --->> "%REPORT%"
del "%TEMP%\dz_credstore_done.txt" 2>nul
del "%TEMP%\dz_credstore_gap.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check CredStores>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check CredStores>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Browser credential store check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1555.003 "Browser credential store check NOT performed - tool missing"
)
if exist "%TEMP%\dz_credstore_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 18 T1555.003 "Browser credential store check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_credstore_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_credstore_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Browser credential store check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1555.003 "Browser credential store check produced no verdict - NOT performed"
)
del "%TEMP%\dz_credstore_done.txt" 2>nul

:: --- [CTI] AiTM Phishing / Token Theft Artifacts (T1557.001) ---
echo.>> "%REPORT%"
echo --- [CTI][T1557.001] AiTM Phishing - Suspicious AAD Token Cache --->> "%REPORT%"
del "%TEMP%\dz_tokencache_done.txt" 2>nul
del "%TEMP%\dz_tokencache_gap.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check TokenCache>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check TokenCache>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Token cache activity check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1557.001 "Token cache activity check NOT performed - tool missing"
)
if exist "%TEMP%\dz_tokencache_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 18 T1557.001 "Token cache activity check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_tokencache_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_tokencache_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Token cache activity check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1557.001 "Token cache activity check produced no verdict - NOT performed"
)
del "%TEMP%\dz_tokencache_done.txt" 2>nul

:: --- [CTI] Ransomware Precursors (T1490 + T1486) ---
echo.>> "%REPORT%"
echo --- [CTI][T1490] Ransomware Precursors - VSS/BCDEdit/Recovery Tampering (last 24h) --->> "%REPORT%"
echo  Command: wevtutil qe Security /q:"*[System[(EventID=4688)]]" /c:1000 /rd:true /f:text ^| select_lines.ps1 "vssadmin delete" "wmic shadowcopy" "bcdedit /set {default} recoveryenabled no" "wbadmin delete" "disableshadowcopy">> "%REPORT%"
wevtutil qe Security /q:"*[System[(EventID=4688) and TimeCreated[@SystemTime>='%WEVT_24H_AGO%']]]" /c:1000 /rd:true /f:text > "%TEMP%\dz_evt.tmp" 2>nul
set "_WEV=!errorlevel!"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\select_lines.ps1" -Path "%TEMP%\dz_evt.tmp" "vssadmin delete" "wmic shadowcopy" "bcdedit /set {default} recoveryenabled no" "wbadmin delete" "disableshadowcopy">> "%REPORT%" 2>&1
set "_SEL=!errorlevel!"
del "%TEMP%\dz_evt.tmp" 2>nul
call :dz_evt_verdict 18 T1490 list "Ransomware-precursor listing (Event 4688)"

echo.>> "%REPORT%"
echo --- [CTI][T1486] Ransomware File Extension Survey --->> "%REPORT%"
del "%TEMP%\dz_ransom_done.txt" 2>nul
del "%TEMP%\dz_ransom_gap.txt" 2>nul
del "%TEMP%\dz_ransom_hit.txt" 2>nul
echo  Command: powershell -File tools\file_walk_check.ps1 -Check RansomExt>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\file_walk_check.ps1" -Check RansomExt>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\file_walk_check.ps1 not found -- Ransomware-extension check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1486 "Ransomware-extension check NOT performed - tool missing"
)
if exist "%TEMP%\dz_ransom_hit.txt" (
    call :dz_finding CRITICAL 18 T1486 "Files with ransomware-associated extensions present"
    del "%TEMP%\dz_ransom_hit.txt" 2>nul
)
if exist "%TEMP%\dz_ransom_gap.txt" (
    rem A gap is its own row, beside a finding or alone.
    call :dz_finding WARNING 18 T1486 "Ransomware-extension check NOT performed in full - folders or files could not be read, or the time budget ran out"
    del "%TEMP%\dz_ransom_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_ransom_done.txt" if exist "%SCRIPT_DIR%tools\file_walk_check.ps1" (
    echo [WARNING] Ransomware-extension check produced no verdict -- NOT performed: tools\file_walk_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1486 "Ransomware-extension check produced no verdict - NOT performed"
)
del "%TEMP%\dz_ransom_done.txt" 2>nul

:: --- [CTI] EDR/AV Tampering via Driver Load (T1562.001) ---
echo.>> "%REPORT%"
echo --- [CTI][T1562.001] Kernel Driver Audit (BYOVD by hash + unsigned by signature) --->> "%REPORT%"
echo  Command: powershell -File tools\driver_audit.ps1>> "%REPORT%"
echo  Enumerates loaded + on-disk drivers and judges each by SHA256 ^(known-bad^),>> "%REPORT%"
echo  filename, and Authenticode -- so a renamed or relocated vulnerable driver>> "%REPORT%"
echo  cannot evade by name alone ^(the old 12-name Test-Path scan could^).>> "%REPORT%"
del "%TEMP%\dz_driver.txt" 2>nul
del "%TEMP%\dz_driver_gap.txt" 2>nul
del "%TEMP%\dz_driver_deferred.txt" 2>nul
:: The hash list is the RUNTIME one in IOCDIR, the same one 18k reads, so an
:: -updateTTP refresh reaches the driver audit too; it used to read the
:: shipped copy beside the tool.
if exist "%SCRIPT_DIR%tools\driver_audit.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\driver_audit.ps1" -HashList "%IOCDIR%\ioc_hashes.txt">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\driver_audit.ps1 not found -- kernel driver audit NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1562.001 "Kernel driver audit NOT performed - tool missing"
)
if exist "%TEMP%\dz_driver.txt" (
    set "_DRVSEV="
    set /p _DRVSEV=<"%TEMP%\dz_driver.txt"
    call :dz_finding !_DRVSEV! 18 T1562.001 "Known-bad or unsigned kernel driver present (BYOVD / EDR-kill risk)"
    del "%TEMP%\dz_driver.txt" 2>nul
)
if exist "%TEMP%\dz_driver_gap.txt" (
    rem A gap is its own row: the tool could not perform (part of) this check.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_driver_gap.txt"
    call :dz_finding !_GAPSEV! 18 T1562.001 "Kernel driver audit NOT performed in full - drivers, the hash list or a drop folder could not be read"
    del "%TEMP%\dz_driver_gap.txt" 2>nul
)
if exist "%TEMP%\dz_driver_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_driver_deferred.txt" 2>nul
)

:: --- [CTI] Suspicious Service Creation - Event 7045 Anomalies ---
echo.>> "%REPORT%"
echo --- [CTI][T1543.003] Suspicious Service Installs (Event 7045 from Temp/Public) --->> "%REPORT%"
del "%TEMP%\dz_svc7045_hit.txt" 2>nul
del "%TEMP%\dz_svc7045_gap.txt" 2>nul
del "%TEMP%\dz_svc7045_deferred.txt" 2>nul
del "%TEMP%\dz_svc7045_done.txt" 2>nul
echo  Command: powershell -File tools\event_scan_check.ps1 -Check ServiceInstalls>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check ServiceInstalls>> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\event_scan_check.ps1 not found -- service-install check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1543.003 "Service-install check NOT performed - tool missing"
)
if exist "%TEMP%\dz_svc7045_hit.txt" (
    call :dz_finding WARNING 18 T1543.003 "Suspicious service installation in Event 7045"
    del "%TEMP%\dz_svc7045_hit.txt" 2>nul
)
if exist "%TEMP%\dz_svc7045_gap.txt" (
    call :dz_finding WARNING 18 T1543.003 "Service-install check NOT performed - the System log could not be read"
    del "%TEMP%\dz_svc7045_gap.txt" 2>nul
)
if exist "%TEMP%\dz_svc7045_deferred.txt" (
    set "_S7DEF=0"
    set /p _S7DEF=<"%TEMP%\dz_svc7045_deferred.txt"
    set /a DEFERRED_COUNT+=!_S7DEF!
    del "%TEMP%\dz_svc7045_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_svc7045_done.txt" if exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] Service-install check produced no verdict -- NOT performed: tools\event_scan_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1543.003 "Service-install check produced no verdict - NOT performed"
)
del "%TEMP%\dz_svc7045_done.txt" 2>nul

:: --- [CTI] COM Object Hijacking (T1546.015) ---
echo.>> "%REPORT%"
echo --- [CTI][T1546.015] COM Object Hijacking - User CLSID Overrides --->> "%REPORT%"
echo  Command: powershell -File tools\com_clsid_check.ps1>> "%REPORT%"
del "%TEMP%\dz_com.txt" 2>nul
del "%TEMP%\dz_com_gap.txt" 2>nul
del "%TEMP%\dz_com_done.txt" 2>nul
if exist "%SCRIPT_DIR%tools\com_clsid_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\com_clsid_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\com_clsid_check.ps1 not found -- COM CLSID override check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1546.015 "COM CLSID override check NOT performed - tool missing"
)
if not exist "%TEMP%\dz_com_done.txt" if exist "%SCRIPT_DIR%tools\com_clsid_check.ps1" (
    echo [WARNING] COM CLSID override check produced no verdict -- NOT performed: tools\com_clsid_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING 18 T1546.015 "COM CLSID override check produced no verdict - NOT performed"
)
del "%TEMP%\dz_com_done.txt" 2>nul
if exist "%TEMP%\dz_com_gap.txt" (
    rem A gap is its own row, beside a finding or alone: a CLSID key could not be read.
    call :dz_finding WARNING 18 T1546.015 "COM CLSID override check NOT performed in full - a CLSID key could not be read"
    del "%TEMP%\dz_com_gap.txt" 2>nul
)
if exist "%TEMP%\dz_com.txt" (
    set "_COMSEV="
    set /p _COMSEV=<"%TEMP%\dz_com.txt"
    call :dz_finding !_COMSEV! 18 T1546.015 "Suspicious COM CLSID override"
    del "%TEMP%\dz_com.txt" 2>nul
)

:: --- [CTI] Living-off-the-Cloud: Azure/M365 CLI Token Files ---
echo.>> "%REPORT%"
echo --- [CTI] Cloud Token Theft - Azure/AWS/GCP CLI Credential Files --->> "%REPORT%"
echo  Command: powershell -File tools\account_files_check.ps1 -Check CloudCreds>> "%REPORT%"
:: Each file asked for with -EA Stop; absent only when its folder answers
:: without it. A Test-Path here read a denied token file as "no cloud attack
:: surface", an [OK] over a file it could not see.
del "%TEMP%\dz_cloudcred_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\account_files_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\account_files_check.ps1" -Check CloudCreds>> "%REPORT%" 2>&1
) else (
    echo [WARNING] Cloud CLI credential check NOT performed -- tools\account_files_check.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING 18 T1528 "Cloud CLI credential check NOT performed - tools\account_files_check.ps1 missing"
)
if exist "%TEMP%\dz_cloudcred_gap.txt" (
    call :dz_finding WARNING 18 T1528 "Cloud CLI credential check NOT performed in full - a credential file or its folder could not be read"
    del "%TEMP%\dz_cloudcred_gap.txt" 2>nul
)

:: --- [CTI] Explicit Credential Logon - Event 4648 (T1078) ---
echo.>> "%REPORT%"
echo --- [CTI][T1078] Explicit Credential Logons - Event 4648 --->> "%REPORT%"
echo  Command: powershell -File tools\event_scan_check.ps1 -Check SecurityList -Ids 4648 -Fields SubjectUserName,TargetUserName,TargetServerName,ProcessName -Label "Explicit-credential sign-ins - Event 4648"   [each field read by name from the record XML]>> "%REPORT%"
call :dz_seclist "4648" "SubjectUserName,TargetUserName,TargetServerName,ProcessName" "Explicit-credential sign-ins - Event 4648" 18 T1078

:: --- [CTI] SSH Server (OpenSSH) Enabled Check ---
echo.>> "%REPORT%"
echo --- [CTI] OpenSSH Server Lateral Movement Surface --->> "%REPORT%"
del "%TEMP%\dz_sshd_hit.txt" 2>nul
del "%TEMP%\dz_sshd_gap.txt" 2>nul
del "%TEMP%\dz_sshd_keys_gap.txt" 2>nul
del "%TEMP%\dz_sshd_deferred.txt" 2>nul
del "%TEMP%\dz_sshd_state.txt" 2>nul
echo  Command: powershell -File tools\sshd_check.ps1>> "%REPORT%"
if exist "%SCRIPT_DIR%tools\sshd_check.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\sshd_check.ps1">> "%REPORT%" 2>&1
) else (
    echo [WARNING] tools\sshd_check.ps1 not found -- OpenSSH Server check NOT performed.>> "%REPORT%"
    call :dz_finding WARNING 18 T1021.004 "OpenSSH Server check NOT performed - tool missing"
)
if exist "%TEMP%\dz_sshd_hit.txt" (
    call :dz_finding WARNING 18 T1021.004 "OpenSSH Server (sshd) is running"
    del "%TEMP%\dz_sshd_hit.txt" 2>nul
)
if exist "%TEMP%\dz_sshd_gap.txt" (
    call :dz_finding WARNING 18 T1021.004 "OpenSSH Server check NOT performed - the sshd service could not be queried"
    del "%TEMP%\dz_sshd_gap.txt" 2>nul
)
if exist "%TEMP%\dz_sshd_keys_gap.txt" (
    call :dz_finding WARNING 18 T1021.004 "OpenSSH administrator keys check NOT performed - the keys folder is not on this PC"
    del "%TEMP%\dz_sshd_keys_gap.txt" 2>nul
)
if exist "%TEMP%\dz_sshd_deferred.txt" (
    set "_SHDEF=0"
    set /p _SHDEF=<"%TEMP%\dz_sshd_deferred.txt"
    set /a DEFERRED_COUNT+=!_SHDEF!
    del "%TEMP%\dz_sshd_deferred.txt" 2>nul
)
set "_TS="
if exist "%TEMP%\dz_sshd_state.txt" set /p _TS=<"%TEMP%\dz_sshd_state.txt"
del "%TEMP%\dz_sshd_state.txt" 2>nul
if defined _TS if "!_TS:~0,5!"=="sshd=" set "SSHD_STATE=!_TS!"
if not "!SSHD_STATE:~0,5!"=="sshd=" if exist "%SCRIPT_DIR%tools\sshd_check.ps1" (
    echo [WARNING] OpenSSH Server check produced no verdict -- NOT performed: tools\sshd_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 18 T1021.004 "OpenSSH Server check produced no verdict - NOT performed"
)
echo.>> "%REPORT%"

:: --- [CTI-AUTO] Execute auto-generated TTP blocks from -updateTTP ---
set "TTP_BLOCKS=%OUTDIR%\ThreatLists\ttp_generated_checks.bat"
:: Each generated block calls tools\ttp_detect.ps1, which appends one row per
:: hit, gap or deferral to dz_ttpauto_rows.txt: the generated file cannot
:: reach :dz_finding itself, so its blocks used to print [SEV] into the report
:: and raise nothing. The rows are raised here once it returns.
:: The file is CALLED, on every audit, and -updateTTP only ever appends to it,
:: so a line an earlier version wrote stays: the one-liners that printed
:: "check clear." over a query that failed, and a value with a single percent
:: sign, which cmd expands. So it runs only when tools\ttp_merge.ps1 finds
:: every line in it to be one this version writes; no answer is not a yes.
:: The way out is -resetTTP, then -updateTTP.
del "%TEMP%\dz_ttpauto_rows.txt" 2>nul
del "%TEMP%\dz_ttpblocks.txt" 2>nul
set "_TTPOLD="
set "_TTPV="
if exist "%TTP_BLOCKS%" echo.>> "%REPORT%"
if exist "%TTP_BLOCKS%" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ttp_merge.ps1" -VerifyBlocks "%TTP_BLOCKS%" -MarkerFile "%TEMP%\dz_ttpblocks.txt">> "%REPORT%" 2>&1
if exist "%TEMP%\dz_ttpblocks.txt" set /p _TTPV=<"%TEMP%\dz_ttpblocks.txt"
if exist "%TTP_BLOCKS%" if /i not "%_TTPV%"=="ok" set "_TTPOLD=1"
if exist "%TTP_BLOCKS%" if not defined _TTPOLD (
    echo --- Executing auto-generated CTI detection blocks --->> "%REPORT%"
    echo %C_CYAN%[18/18]%C_RESET% Running auto-generated TTP checks from SENTINEL-X...
    call "%TTP_BLOCKS%"
)
if defined _TTPOLD if not defined _TTPV echo [WARNING] Auto-generated CTI checks NOT performed -- ThreatLists\ttp_generated_checks.bat could not be checked line by line before it was run (tools\ttp_merge.ps1 gave no answer), so it was not run.>> "%REPORT%"
if defined _TTPOLD call :dz_finding WARNING 18 CTIAUTO "Auto-generated CTI checks NOT performed - ThreatLists\ttp_generated_checks.bat was not run"
set "_TTPOLD="
set "_TTPV="
del "%TEMP%\dz_ttpblocks.txt" 2>nul
if exist "%TEMP%\dz_ttpauto_rows.txt" for /f "usebackq tokens=1,2,* delims=|" %%a in ("%TEMP%\dz_ttpauto_rows.txt") do call :dz_ttpauto_row %%a %%b "%%c"
del "%TEMP%\dz_ttpauto_rows.txt" 2>nul

:: ---- Section 18/18 verdict -----------------------------------------------
echo.>> "%REPORT%"
call :dz_section_clean 18
if "!DZ_SEC_CLEAN!"=="1" (
    echo  [SECTION 18/18 RESULT: CLEAN -- no issues detected]>> "%REPORT%"
) else (
    echo  [SECTION 18/18 RESULT: ISSUES FOUND -- review [WARNING] entries above]>> "%REPORT%"
)
echo ====================================================================>> "%REPORT%"
rem ---- Audit self-check: a printed finding must have been RAISED ----
rem A finding printed into the report but missing from the ledger is invisible
rem in FINDINGS COUNTED, in the section verdict and in the exit code. The
rem detection harness has asserted this for a long time; a REAL run never
rem checked itself, so a live ASR miss sat in a user report unnoticed.
rem The tool reads %REPORT%, so its own output goes to a temp file first --
rem reading and appending the same file at once is what started all this.
del "%TEMP%\dz_verdict_gap.txt" 2>nul
if exist "%SCRIPT_DIR%tools\verdict_audit.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\verdict_audit.ps1" -Report "%REPORT%" -Ledger "%LEDGER%" -MarkerFile "%TEMP%\dz_verdict_gap.txt" > "%TEMP%\dz_vaudit.txt" 2>&1
    echo.>> "%REPORT%"
    echo --- Audit self-check: every printed finding reached the ledger --->> "%REPORT%"
    type "%TEMP%\dz_vaudit.txt">> "%REPORT%"
    del "%TEMP%\dz_vaudit.txt" 2>nul
)
if exist "%TEMP%\dz_verdict_gap.txt" (
    call :dz_finding WARNING INIT AUDITGAP "A section printed a finding that never reached the findings ledger, or holds a ledger record the report never shows - see the audit self-check in the report"
    del "%TEMP%\dz_verdict_gap.txt" 2>nul
)
:: ====================================================================
:: POST-AUDIT: FREE SPACE CAPTURE AND LIVE SECURITY SUMMARY
:: ====================================================================
echo --- Post-Audit Free Space --->> "%REPORT%"
echo  Command: powershell -Command "Get-CimInstance Win32_LogicalDisk | Where-Object DeviceID -eq $env:SystemDrive | Select-Object -Expand FreeSpace">> "%REPORT%"
echo (Get-CimInstance Win32_LogicalDisk -Filter "DeviceID='%SystemDrive%'" -EA SilentlyContinue).FreeSpace > "%PSRUN%"
for /f "usebackq" %%a in (`%PWSH% -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%" 2^>nul`) do (
    if not "%%a"=="" if not "%%a"=="0" set "FREE_AFTER=%%a"
)
if not "%FREE_AFTER%"=="0" goto :freeafter_done
for /f "tokens=2 delims==" %%a in ('wmic logicaldisk where "DeviceID=^'%SystemDrive%^'" get FreeSpace /value 2^>nul') do (
    if not "%%a"=="" set "FREE_AFTER=%%a"
)
set "FREE_AFTER=%FREE_AFTER: =%"
:freeafter_done
echo Free space before audit : %FREE_BEFORE% bytes>> "%REPORT%"
echo Free space after audit  : %FREE_AFTER% bytes>> "%REPORT%"
echo.>> "%REPORT%"

echo.
echo %C_BOLD%%C_WHITE%====================================================================
echo  Computing live security summary...
echo ====================================================================%C_RESET%
echo.

:: ---- Report [CRITICAL]-line census (ledger-divergence alarm input) -------
:: Sections print [CRITICAL] findings into the report but could historically
:: only raise the exit code to 2; code 8 depended entirely on the end-of-run
:: summary block re-deriving them. Count section-level [CRITICAL] lines from
:: the report directly so the exit code reflects them even if the summary
:: block fails. \A anchors the line start so prose mentions of the tag do
:: not count. Runs BEFORE the summary is appended, so summary lines (which
:: escalate separately via the CRIT token) are not double-counted.
set "CRIT_COUNT=0"
:: Read through a file and set /p. This was a for /f backtick command that
:: began with "%PWSH%", the shape cmd /c mangles (it strips the outer quotes),
:: so it never produced a number: CRIT_COUNT kept its 0 and the alarm it feeds
:: could never fire. The report path comes from the environment, never pasted
:: between single quotes, where a profile folder like C:\Users\O'Brien ended
:: the string early. CRIT_READ says whether a count was read at all.
set "CRIT_READ=0"
del "%TEMP%\dz_critcount.txt" 2>nul
"%PWSH%" -NoProfile -NonInteractive -Command "@(Select-String -LiteralPath $env:REPORT -Pattern '\A\[CRITICAL\]').Count" > "%TEMP%\dz_critcount.txt" 2>nul
:: Undefined first, so an empty file cannot pass the old 0 off as a count.
:: Percent, not delayed, expansion on the pipe line: each side of a pipe runs
:: in a new cmd, where delayed expansion is off.
set "CRIT_COUNT="
if exist "%TEMP%\dz_critcount.txt" set /p CRIT_COUNT=<"%TEMP%\dz_critcount.txt"
del "%TEMP%\dz_critcount.txt" 2>nul
echo(%CRIT_COUNT%| findstr /r /x "[0-9][0-9]*" >nul && set "CRIT_READ=1"
if "%CRIT_READ%"=="0" set "CRIT_COUNT=0"
rem Flip step 2: the count above no longer raises the exit code or the
rem findings tally -- it feeds the ledger-divergence alarm in the exit
rem block below. The ledger (via :dz_finding) is the only findings source.

set "SUMFILE=%TEMP%\AuditSummary_%TIMESTAMP%.txt"
set "SUMCODE=%TEMP%\AuditCode_%TIMESTAMP%.txt"
set "SUMCOUNT=%TEMP%\AuditCount_%TIMESTAMP%.txt"
set "REMEDIATION=%OUTDIR%\Remediation_!TIMESTAMP!.ps1"
rem Staged remediation: stage 1 applies the safe, reversible fixes; the
rem enforce script applies the changes worth observing in audit mode first;
rem the undo script reverses what either of them applied.
set "REMEDIATION_ENF=%OUTDIR%\Remediation_!TIMESTAMP!_enforce.ps1"
set "REMEDIATION_UNDO=%OUTDIR%\Remediation_!TIMESTAMP!_undo.ps1"

:: ---- Seed remediation script with a safety header -------------------
:: The script self-aborts unless the user edits the FIRST LINE to flip
:: the IReadAndUnderstand flag. This prevents running a half-baked
:: remediation by accident.
call :dz_seed_rem "%REMEDIATION%" "APPLY (stage 1) -- safe, reversible fixes" "There is NO automatic undo built in, but every change below carries an UNDO line, and Remediation_..._undo.ps1 collects them."
call :dz_seed_rem "%REMEDIATION_ENF%" "ENFORCE (stage 2) -- changes to observe first" "Run stage 1 first, leave it for a few days, then review what audit mode logged before running this."
call :dz_seed_rem "%REMEDIATION_UNDO%" "UNDO -- reverse what the other two applied" "Run this only to back out a change that broke something. Security improvements are intentionally NOT reversed here."

:: ---- Write PS summary script ----------------------------------------
:: Uses echo >> PSRUN approach (proven reliable, avoids all batch/PS escaping issues)
echo $sw='%SMART_WARN%' > "%PSRUN%"
echo $sg='%SMART_GAP%' >> "%PSRUN%"
echo $isAdmin='1' >> "%PSRUN%"
:: Every path below is read from the environment (cmd's variables are the
:: child's environment), never pasted between single quotes: a profile
:: folder like C:\Users\O'Brien made the whole dashboard script a parse
:: error, so that user got no dashboard and no remediation script.
echo $scf=$env:SUMCODE >> "%PSRUN%"
echo $scnt=$env:SUMCOUNT >> "%PSRUN%"
echo $rem=$env:REMEDIATION >> "%PSRUN%"
echo $enf=$env:REMEDIATION_ENF >> "%PSRUN%"
echo $und=$env:REMEDIATION_UNDO >> "%PSRUN%"
rem The findings ledger is COMPLETE by the time this block runs (the last
rem :dz_finding call site precedes it), so fixes can key off it instead of
rem off rendered dashboard prose. That is what lets a ledger-only finding
rem such as the ASR rules queue a fix at all.
echo $lgp=$env:LEDGER >> "%PSRUN%"
echo $r=@();$cr=0;$wa=0;$pa=0;$inf=0 >> "%PSRUN%"
echo function ck($s,$m,$d=''){$icon=if($s-eq 'CRIT'){'[^^!^^! CRITICAL ^^!^^!]'}elseif($s-eq 'WARN'){'[  WARNING   ]'}elseif($s-eq 'PASS'){'[    OK      ]'}else{'[    INFO    ]'};$script:r+='  '+$icon+'  '+$m;if($d){$script:r+='                     Fix: '+$d};switch($s){'CRIT'{$script:cr++}'WARN'{$script:wa++}'PASS'{$script:pa++}'INFO'{$script:inf++}}} >> "%PSRUN%"
echo function sec($t){$script:r+='';$script:r+=('  --- '+$t+' ').PadRight(70,'-')} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== ACTIVE COMPROMISE =============================================
echo sec 'ACTIVE COMPROMISE INDICATORS' >> "%PSRUN%"
echo $lc='%LOGCLEAR_STATE%';if($lc -match 'sec=critical'){ck 'CRIT' 'Security event log was CLEARED (Section 16)' 'Cleared during this PC''s own life -- Section 16 says how that was decided. Attacker erased evidence: treat as active compromise.'}elseif($lc -match 'sec=prep'){ck 'WARN' 'Security event log was cleared before this PC took its current name (Section 16)' 'Section 16 names both computer names: the shape of a Windows image being prepared. If you did not build this image or get it from a source you trust, treat it as a compromise.'}elseif($lc -match 'sec=none'){ck 'PASS' 'Security event log has not been cleared (Section 16)'}elseif($lc -match 'sec=deferred'){ck 'INFO' 'Security event log clears: NOT graded -- deferred, needs admin (Section 16)'}else{ck 'INFO' 'Security event log clears: NOT graded -- Section 16 could not read the Security log'} >> "%PSRUN%"
echo if($lc -match 'sys=cleared'){ck 'WARN' 'An event log was cleared - Event 104 (Section 16)' 'Section 16 names which log. A routine System-log clear is often benign: updates, driver installs, disk cleanup. A cleared Sysmon or PowerShell log is not. The Security log 1102 is graded separately above.'}elseif($lc -match 'sys=none'){ck 'PASS' 'No event log has been cleared - Event 104 (Section 16)'}else{ck 'INFO' 'Event 104 log clears: NOT graded -- Section 16 could not read the System log'} >> "%PSRUN%"
echo $ae='%ACCTEV_STATE%';if($ae -match 'e4720=(\d+)'){if([int]$matches[1] -gt 0){ck 'WARN' ("New local accounts created: "+$matches[1]+" events (Section 16)") 'Review account names in Section 16'}else{ck 'PASS' 'No new local account creation events - 4720 (Section 16)'}}elseif($ae -match 'e4720=deferred'){ck 'INFO' 'New-account events (4720): NOT graded -- deferred, needs admin (Section 16)'}else{ck 'INFO' 'New-account events (4720): NOT graded -- Section 16 could not read the Security log'} >> "%PSRUN%"
echo if($ae -match 'e4732=(\d+)'){if([int]$matches[1] -gt 0){ck 'WARN' ("Users added to Administrators: "+$matches[1]+" events (Section 16)") 'Review account names in Section 16'}else{ck 'PASS' 'No unexpected additions to Administrators group - 4732 (Section 16)'}}elseif($ae -match 'e4732=deferred'){ck 'INFO' 'Privileged-group events (4732): NOT graded -- deferred, needs admin (Section 16)'}else{ck 'INFO' 'Privileged-group events (4732): NOT graded -- Section 16 could not read the Security log'} >> "%PSRUN%"
echo $ppS='%PORTPROXY_STATE%';if($ppS -like 'pp=rules*'){ck 'WARN' 'netsh portproxy tunnel rules are ACTIVE - Section 17' 'Volt Typhoon C2 IOC, or a WSL2/Docker/Hyper-V forward. Section 17 lists each rule; delete only one you do not recognise.'}elseif($ppS -like 'pp=none*'){ck 'PASS' 'No netsh portproxy tunnel rules - Section 17'}elseif($ppS -like 'pp=deferred*'){ck 'INFO' 'netsh portproxy rules: NOT graded -- deferred, needs admin - Section 17'}else{ck 'INFO' 'netsh portproxy rules: NOT graded -- Section 17 could not read them'} >> "%PSRUN%"
echo $pc='%PIPES_CS_STATE%';if($pc -match 'cs=(\d+)'){if([int]$matches[1] -gt 0){ck 'WARN' ('Cobalt Strike default named pipes present: '+$matches[1]+' (Section 17)') 'Possible active C2. See Section 17 for the pipe names.'}else{ck 'PASS' 'No Cobalt Strike default named pipes detected (Section 17)'}}else{ck 'INFO' 'Cobalt Strike named pipes: NOT graded -- Section 17 could not list the pipes'} >> "%PSRUN%"
echo $ws='%WMISUB_STATE%';if($ws -match 'filter=(\d+)'){if([int]$matches[1] -gt 0){ck 'WARN' ('Non-default WMI EventFilter subscriptions present: '+$matches[1]+' (Section 17)') 'Stealthy reboot-persistent implant. See Section 17 for the filters and their queries.'}else{ck 'PASS' 'No non-default WMI permanent EventFilter subscriptions (Section 17)'}}elseif($ws -match 'filter=deferred'){ck 'INFO' 'WMI EventFilter subscriptions: NOT graded -- deferred, needs admin (Section 17)'}else{ck 'INFO' 'WMI EventFilter subscriptions: NOT graded -- Section 17 could not query root\subscription'} >> "%PSRUN%"
if "%PROCPATH_STATE%"=="warn" echo ck 'WARN' 'Suspicious process paths: %PROCPATH_BAD% of %PROCPATH_TOTAL% in the Section 4 process snapshot' 'Running from Temp, Downloads, Users\Public or $Recycle, or not validly signed: %PROCPATH_NAMES%. Full paths in Section 4. This tile reports the Section 4 grade itself -- it does not enumerate the process list a second time.' >> "%PSRUN%"
if "%PROCPATH_STATE%"=="info" echo ck 'INFO' 'Processes from user-profile paths, all validly signed: %PROCPATH_TOTAL% in the Section 4 process snapshot' '%PROCPATH_NAMES%. Per-user installs (Brave, Chrome, Edge, Slack, Teams, VS Code) live under AppData by design. Context, not a finding.' >> "%PSRUN%"
if "%PROCPATH_STATE%"=="ok" echo ck 'PASS' 'No processes from Temp / AppData / Downloads / Public in the Section 4 process snapshot' >> "%PSRUN%"
if "%PROCPATH_STATE%"=="ungraded" echo ck 'INFO' 'Processes from user-profile paths were NOT graded' 'Section 4 could not enumerate processes, or the grader returned no verdict. This tile states no verdict rather than an all-clear -- see Section 4.' >> "%PSRUN%"
if "%DNSPROBE_STATE%"=="warn" echo ck 'WARN' 'DNS/HOSTS blackhole of update/security domains' 'A legitimate Windows/Defender/update domain did not resolve to a public IP -- see the Section 3 -dnsprobe output. T1562.001 defense evasion.' >> "%PSRUN%"
if "%DNSPROBE_STATE%"=="clean" echo ck 'PASS' 'DNS integrity probe clean -- update/security domains resolve normally' >> "%PSRUN%"
if "%DNSPROBE_STATE%"=="unverified" echo ck 'INFO' 'DNS integrity probe could NOT verify update/security domains' 'None of the probed domains resolved when Section 3 ran -- the machine was offline or its resolver was unreachable. Not a blackhole finding, and not an all-clear: re-run with -dnsprobe once connected.' >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== CREDENTIAL PROTECTION =========================================
echo sec 'CREDENTIAL PROTECTION  (Section 12)' >> "%PSRUN%"
echo $v='%PPL_STATE%';if($v -eq 'on'){ck 'PASS' 'LSASS PPL protection enabled (Section 12)'}elseif($v -eq 'pending'){ck 'WARN' 'LSASS protection set but not in effect this boot (Section 12)' 'RunAsPPL is set but LSASS did not start protected: reboot, or value 2 is not enforced on this build (needs Windows 11 22H2+). Section 12 has the evidence.'}elseif($v -eq 'off'){ck 'WARN' 'LSASS PPL not enabled (Section 12)' 'Set RunAsPPL=dword:2 (protected, still removable) in HKLM\SYSTEM\...\Lsa and reboot. Prevents Mimikatz credential dump. Do NOT use 1: that writes a UEFI variable you cannot undo from the registry, and any smart-card driver, cryptographic plug-in or password filter that is not Microsoft-signed then fails to load and you may be unable to sign in.'}else{ck 'INFO' 'LSASS PPL: NOT graded -- Section 12 could not determine the LSA Protection state'} >> "%PSRUN%"
echo $cs='%CRED_STATE%';$lv='';if($cs -match 'level=([0-5])'){$lv=$matches[1]};if($cs -like 'wdigest=on,*'){ck 'CRIT' 'WDigest ENABLED -- plaintext passwords are cached in RAM' 'Set UseLogonCredential=0 in HKLM\...\WDigest and reboot immediately'}elseif($cs -like 'wdigest=off,*'){ck 'PASS' 'WDigest disabled (UseLogonCredential=0)'}elseif($cs -like 'wdigest=absent,*'){ck 'PASS' 'WDigest not set (default off on Win8.1+)'}elseif($cs -like 'wdigest=odd,*'){ck 'WARN' 'WDigest UseLogonCredential is not a number -- state unknown (Section 12)' 'Only 0 and 1 are defined. See Section 12 for the value.'}else{ck 'INFO' 'WDigest: NOT graded -- Section 12 could not read it'} >> "%PSRUN%"
echo if($cs -like '*,ntlm=weak,*'){ck 'WARN' ('NTLMv1 allowed (Level='+$lv+')') 'Set LmCompatibilityLevel=5 in HKLM\...\Lsa. NTLMv1 is crackable and relayable.'}elseif($cs -like '*,ntlm=ok,*'){ck 'PASS' ('NTLM level '+$lv+': NTLMv2 responses only (Section 12)')}elseif($cs -like '*,ntlm=default,*'){ck 'INFO' 'NTLM level not explicitly set -- the Windows default applies (NTLMv2 response only). Not a finding; set it explicitly to pin the behaviour.'}elseif($cs -like '*,ntlm=odd,*'){ck 'WARN' 'LmCompatibilityLevel holds an unexpected value (Section 12)' 'Only 0 to 5 are defined. See Section 12 for the value.'}else{ck 'INFO' 'NTLM level: NOT graded -- Section 12 could not read it'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== WINDOWS DEFENDER ==============================================
echo sec 'WINDOWS DEFENDER  (Section 9)' >> "%PSRUN%"
echo $dcMode='%DEFCORE_MODE%';$dcRt='%DEFCORE_RT%';$dcGraded='%DEFCORE_GRADED%';$dcTamper='%DEFCORE_TAMPER%';$dcSigAge=[int]'%DEFCORE_SIGAGE%';$dcPassive=($dcMode -ne '' -and $dcMode -ne 'unknown' -and $dcMode -notmatch 'Normal') >> "%PSRUN%"
echo $dcTamperOff=$(if($dcGraded -eq '1' -and $dcTamper -ne '1' -and '%DEFCORE_WHYS%' -ne 'stdmasked'){'yes'}else{'no'});$dcSigOld=$(if($dcGraded -eq '1' -and $dcSigAge -gt 7){'yes'}else{'no'}) >> "%PSRUN%"
echo $dxGraded='%DEFEXCL_GRADED%';$dxPaths=[int]'%DEFEXCL_PATHS%';$dxProcs=[int]'%DEFEXCL_PROCS%';$dxExts=[int]'%DEFEXCL_EXTS%' >> "%PSRUN%"
echo $dcWhy='%DEFCORE_WHYS%';$dxWhy='%DEFEXCL_WHY%' >> "%PSRUN%"
echo if($dcGraded -ne '1' -and ($dcWhy -eq 'deferred' -or $dcWhy -eq 'stdmasked')){ck 'INFO' 'Real-time protection: NOT graded on this standard-user token -- Defender does not show it truthfully to this token (Section 9)' 'Run the audit as administrator to grade it.'}elseif($dcGraded -ne '1' -and $dcWhy -eq 'otherav'){ck 'INFO' 'Real-time protection: Defender is not the antivirus here -- Windows Security Center names another (Section 9)' 'Verify that product is running and current.'}elseif($dcGraded -ne '1'){ck 'INFO' 'Real-time protection: NOT graded -- Section 9 could not query Defender' 'Get-MpComputerStatus failed in Section 9 and no other antivirus is known. Open Windows Security and look.'}elseif($dcPassive){ck 'INFO' ('Defender in '+$dcMode+' -- another antivirus product is in control (Section 9)') 'Defender real-time flags read off by design while another product is primary. Verify that product is running and current.'}elseif($dcRt -eq '1'){ck 'PASS' 'Real-time protection enabled'}else{ck 'CRIT' 'Real-time protection DISABLED' 'Run: Set-MpPreference -DisableRealtimeMonitoring $false'} >> "%PSRUN%"
echo if($dcGraded -ne '1' -or $dcWhy -eq 'stdmasked'){ck 'INFO' ('Tamper protection and signature age: NOT graded -- '+$(if($dcWhy -eq 'deferred' -or $dcWhy -eq 'stdmasked'){'Defender does not show them truthfully to this standard-user token'}elseif($dcWhy -eq 'otherav'){'another antivirus is registered'}else{'Section 9 could not query Defender'})+' (Section 9)')}else{if($dcTamper -eq '1'){ck 'PASS' 'Tamper protection enabled'}else{ck 'WARN' 'Tamper protection disabled' 'Enable via Windows Security ^> Virus and threat protection settings'};if($dcSigAge -lt 0){ck 'INFO' 'Signature age: not reported by Defender (Section 9)'}elseif($dcSigAge -gt 7){ck 'WARN' "Signatures are $dcSigAge days old -- updates are not arriving (Section 9)" 'Run: Update-MpSignature'}else{ck 'PASS' "Signatures current ($dcSigAge days old)"}} >> "%PSRUN%"
echo if($dxGraded -ne '1' -and $dxWhy -eq 'deferred'){ck 'INFO' 'Defender exclusions: NOT graded on this standard-user token -- Defender withholds the lists from it (Section 9)' 'Run the audit as administrator to see them.'}elseif($dxGraded -ne '1' -and $dxWhy -eq 'otherav'){ck 'INFO' 'Defender exclusions: Defender is not the antivirus here -- Windows Security Center names another (Section 9)'}elseif($dxGraded -ne '1'){ck 'INFO' 'Defender exclusions: NOT graded -- Section 9 could not read the lists' 'See the Defender exclusions block in Section 9 for why.'}else{if($dxPaths -gt 0){ck 'WARN' "Defender path exclusions configured: $dxPaths (Section 9)" 'Exclusions hide whatever they cover from Defender. Verify each is legitimate; the list is in Section 9.'}else{ck 'PASS' 'No Defender path exclusions configured (Section 9)'};if($dxProcs -gt 0){ck 'WARN' "Defender process exclusions configured: $dxProcs (Section 9)" 'Verify each is legitimate; the list is in Section 9.'}else{ck 'PASS' 'No Defender process exclusions configured (Section 9)'};if($dxExts -gt 0){ck 'WARN' "Defender extension exclusions configured: $dxExts (Section 9)" 'An excluded extension is unscanned wherever it appears. Verify each; the list is in Section 9.'}else{ck 'PASS' 'No Defender extension exclusions configured (Section 9)'}} >> "%PSRUN%"
echo $mdS='%MPDET_STATE%';if($mdS -like 'det=active*'){ck 'CRIT' 'Defender detected malware it did NOT remove - Section 9' 'Section 9 names each threat, its file and why it is still there. Open Windows Security, Protection history; never answer a detection with an exclusion.'}elseif($mdS -like 'det=removed*'){ck 'WARN' 'Defender detected and removed malware on this PC - Section 9' 'Section 9 names each threat and file. Ask how it arrived; a file you recognise, such as a test sample, can be one.'}elseif($mdS -like 'det=none*'){ck 'PASS' 'Defender has no detection on record - Section 9'}elseif($mdS -like 'det=deferred*'){ck 'INFO' 'Defender detection history: NOT graded on this standard-user token - Section 9' 'Run the audit as administrator to read it.'}elseif($mdS -like 'det=otherav*'){ck 'INFO' 'Defender detection history: not applicable -- another antivirus is in force - Section 9'}else{ck 'INFO' 'Defender detection history: NOT graded -- Section 9 could not read it'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== ATTACK SURFACE ================================================
echo sec 'ATTACK SURFACE  (Sections 8, 10, 11)' >> "%PSRUN%"
echo $fs='%FW_STATE%';if($fs -like 'fw=off,profiles=service'){ck 'CRIT' 'Firewall service DISABLED: mpssvc is not running, so no profile filters (Section 8)' 'Run: Set-Service mpssvc -StartupType Automatic; Start-Service mpssvc'}elseif($fs -like 'fw=off,profiles=*'){$fn=@($fs.Substring(16).Split('+'));ck 'CRIT' ('Firewall DISABLED on '+$fn.Count+' profile(s): '+($fn -join ', ')+' (Section 8)') 'Fix: Set-NetFirewallProfile -All -Enabled True'}elseif($fs -like 'fw=on,*'){ck 'PASS' 'All firewall profiles enabled - Domain, Private, Public (effective state, Section 8)'}elseif($fs -like 'fw=deferred,*'){ck 'INFO' 'Firewall state: NOT graded -- deferred, needs administrator (Section 8)'}else{ck 'INFO' 'Firewall state: NOT graded -- Section 8 could not read it'} >> "%PSRUN%"
echo $ss='%SMB1_STATE%';if($ss -eq 'smb1=enabled'){ck 'CRIT' 'SMBv1 ENABLED (EternalBlue CVE-2017-0144)' 'Run: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'}elseif($ss -eq 'smb1=installed'){ck 'WARN' 'SMBv1 server component INSTALLED -- the server setting could not be read (Section 10)' 'Run: Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart'}elseif($ss -eq 'smb1=disabled'){ck 'PASS' 'SMBv1 disabled (EternalBlue not exploitable)'}elseif($ss -eq 'smb1=absent'){ck 'PASS' 'SMBv1 server component not installed (EternalBlue not exploitable)'}elseif($ss -eq 'smb1=deferred'){ck 'INFO' 'SMBv1 state: NOT graded -- deferred, needs administrator (Section 10)'}else{ck 'INFO' 'SMBv1 state: NOT graded -- Section 10 could not read it'} >> "%PSRUN%"
echo $p2=''; if(Test-Path "$env:TEMP\dz_psv2_state.txt"){$p2=[string](Get-Content "$env:TEMP\dz_psv2_state.txt" -EA SilentlyContinue ^| Select-Object -First 1)}; if($p2 -eq 'ENABLED'){ck 'WARN' 'PowerShell v2 ENABLED (AMSI downgrade possible)' 'Run: Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root'}elseif($p2 -eq 'DISABLED'){ck 'PASS' 'PowerShell v2 disabled'}else{ck 'INFO' 'PSv2 state unavailable -- see Section 11'} >> "%PSRUN%"
echo $rs='%RDP_STATE%';if($rs -eq 'rdp=off'){ck 'PASS' 'RDP is disabled'}elseif($rs -eq 'rdp=nla'){ck 'PASS' 'RDP enabled with NLA (Network Level Authentication)'}elseif($rs -eq 'rdp=nonla'){ck 'WARN' 'RDP enabled WITHOUT NLA' 'Set UserAuthentication=1 in HKLM\...\RDP-Tcp or via Group Policy'}elseif($rs -eq 'rdp=nonla-policy'){ck 'WARN' 'RDP enabled WITHOUT NLA -- switched off by Group Policy' 'A local change has no effect. The policy itself has to change. See Section 10.'}elseif($rs -eq 'rdp=missing'){ck 'WARN' 'fDenyTSConnections value MISSING (Section 10)' 'It exists on every Windows. See Section 10.'}else{ck 'INFO' 'RDP: NOT graded -- Section 10 could not read it'} >> "%PSRUN%"
echo $ws='%WINRM_STATE%';if($ws -eq 'winrm=running'){ck 'WARN' 'WinRM RUNNING (remote PowerShell enabled)' 'Disable: Stop-Service WinRM; Set-Service WinRM -StartupType Disabled'}elseif($ws -eq 'winrm=stopped'){ck 'PASS' 'WinRM not running (Section 10)'}elseif($ws -eq 'winrm=absent'){ck 'PASS' 'WinRM service not present (Section 10)'}elseif($ws -eq 'winrm=deferred'){ck 'INFO' 'WinRM: NOT graded -- deferred, needs administrator (Section 10)'}else{ck 'INFO' 'WinRM: NOT graded -- Section 10 could not query it'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== SYSTEM HARDENING ==============================================
echo sec 'SYSTEM HARDENING  (Sections 11, 13)' >> "%PSRUN%"
echo $us='%UAC_STATE%';$uc='';if($us -match 'cpb=([0-5])'){$uc=$matches[1]};if($us -like 'uac=on,*'){ck 'PASS' ('UAC on with prompt (EnableLUA=1, ConsentPrompt='+$uc+')')}elseif($us -like 'uac=off,*'){ck 'CRIT' 'UAC DISABLED -- all processes auto-elevate silently' 'Set EnableLUA=1 in HKLM\...\Policies\System and reboot'}elseif($us -like 'uac=noprompt,*'){ck 'WARN' 'UAC auto-elevates without prompting (ConsentPromptBehaviorAdmin=0)' 'Set ConsentPromptBehaviorAdmin=2 for secure desktop confirmation'}elseif($us -like 'uac=missing,*'){ck 'WARN' 'A UAC policy value is MISSING (Section 13)' 'EnableLUA and ConsentPromptBehaviorAdmin exist on every Windows. See Section 13.'}else{ck 'INFO' 'UAC: NOT graded -- Section 13 could not read it'} >> "%PSRUN%"
echo $cis='%CODEINT_STATE%';if($cis -like '*nointegrity*'){ck 'CRIT' 'Kernel code integrity NOT enforced - unsigned kernel drivers can load (Section 13)' 'The running kernel reports driver signature enforcement OFF. Fix: bcdedit /set nointegritychecks off, then restart.'}elseif($cis -like '*testsign*'){ck 'WARN' 'Driver signature enforcement DISABLED (testsigning=Yes)' 'Unsigned kernel drivers can load. Fix: bcdedit /set testsigning off'}elseif($cis -like '*debug*'){ck 'WARN' 'Kernel debugger attached - code integrity may let unsigned kernel code load (Section 13)' 'Fix: bcdedit /debug off, then restart.'}elseif($cis -eq 'ok'){ck 'PASS' 'Driver signature enforcement active (the running kernel, Section 13)'}else{ck 'INFO' 'Driver signature enforcement: NOT graded -- Section 13 could not ask the running kernel'} >> "%PSRUN%"
echo $blst='%BITLOCKER_STATE%';if($blst -eq 'on'){ck 'PASS' ('BitLocker ON for '+$env:SystemDrive+' (Section 13)')}elseif($blst -eq 'off'){ck 'WARN' ('BitLocker OFF for '+$env:SystemDrive+' (Section 13)') 'Drive unencrypted -- data readable if the drive is removed. BEFORE enabling: save the recovery key OFF this machine (manage-bde -protectors -get C:) or back it up to your Microsoft account. Without it, a later firmware, TPM or boot-config change makes every file on C: permanently unrecoverable. Then: manage-bde -on C:'}elseif($blst -eq 'unavailable'){ck 'INFO' 'BitLocker status unavailable -- see Section 13'}elseif($blst -eq 'deferred'){ck 'INFO' 'BitLocker status check deferred (requires admin)'}else{ck 'INFO' 'BitLocker: NOT graded -- Section 13 recorded no BitLocker state'} >> "%PSRUN%"
echo $ss2='%SBL_STATE%';if($ss2 -eq 'sbl=on'){ck 'PASS' 'PS Script Block Logging enabled (Event 4104 active)'}elseif($ss2 -eq 'sbl=off'){ck 'WARN' 'PS Script Block Logging NOT enabled' 'Set EnableScriptBlockLogging=1 in HKLM\...\ScriptBlockLogging via GPO'}else{ck 'INFO' 'PS Script Block Logging: NOT graded -- Section 11 could not read it'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== PERSISTENCE INTEGRITY =========================================
echo sec 'PERSISTENCE INTEGRITY  (Sections 5, 6, 7)' >> "%PSRUN%"
echo $ws2='%WINLOGON_STATE%';if($ws2 -like 'userinit=ok,*'){ck 'PASS' 'Winlogon Userinit clean (Section 5)'}elseif($ws2 -like 'userinit=modified,*'){ck 'CRIT' 'Winlogon Userinit MODIFIED (see Section 5 for the value)' 'Expected: userinit.exe in the Windows system32 folder, followed by a comma -- malware hijacks this at every login'}elseif($ws2 -like 'userinit=missing,*'){ck 'WARN' 'Winlogon Userinit value MISSING (Section 5)' 'It exists on every Windows. See Section 5.'}else{ck 'INFO' 'Winlogon Userinit: NOT graded -- Section 5 could not read it'} >> "%PSRUN%"
echo if($ws2 -like '*,shell=ok,*'){ck 'PASS' 'Winlogon Shell clean (explorer.exe)'}elseif($ws2 -like '*,shell=modified,*'){ck 'CRIT' 'Winlogon Shell MODIFIED (see Section 5 for the value)' 'Expected: explorer.exe only. Fix via regedit: HKLM\...\Winlogon\Shell'}elseif($ws2 -like '*,shell=missing,*'){ck 'WARN' 'Winlogon Shell value MISSING (Section 5)' 'It exists on every Windows. See Section 5.'}else{ck 'INFO' 'Winlogon Shell: NOT graded -- Section 5 could not read it'} >> "%PSRUN%"
echo if($ws2 -like '*,appinit=empty'){ck 'PASS' 'AppInit_DLLs empty (no injected DLL)'}elseif($ws2 -like '*,appinit=set'){ck 'CRIT' 'AppInit_DLLs set (see Section 5 for the DLL)' 'DLL loads into every GUI process. Clear AppInit_DLLs in HKLM\...\Windows immediately.'}else{ck 'INFO' 'AppInit_DLLs: NOT graded -- Section 5 could not read it'} >> "%PSRUN%"
echo $st6='%SUSPTASK_STATE%';$sn6='%SUSPTASK_N%';if($st6 -eq 'crit'){ck 'CRIT' ("Scheduled task(s) in suspicious locations, unsigned or hard-path: $sn6") 'See Section 6 for the task list and signer status.'}elseif($st6 -eq 'ok'){ck 'PASS' 'No unsigned scheduled tasks in suspicious locations'}else{ck 'INFO' 'Scheduled tasks in suspicious locations were NOT graded' 'Section 6 did not grade the task list; see its NOT performed or DEFERRED line. This tile states Section 6 and does not measure again.'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== ACCESSIBILITY BINARY INTEGRITY (T1546.008) ====================
echo sec 'ACCESSIBILITY BINARY INTEGRITY  T1546.008  (Section 13)' >> "%PSRUN%"
echo $ai='%ACCIFEO_STATE%';if($ai -like 'ifeo=hijack*'){ck 'CRIT' 'IFEO Debugger hijack on an accessibility binary' 'Pressing Shift x5 or Win+U at login = SYSTEM shell. Section 13 lists the binary and the value. Delete the Debugger value in HKLM\...\IFEO\[binary]'}elseif($ai -eq 'ifeo=clean'){ck 'PASS' 'No IFEO Debugger hijacks on accessibility binaries - T1546.008'}else{ck 'INFO' 'Accessibility IFEO Debugger: NOT graded -- Section 13 could not read it'} >> "%PSRUN%"
echo $ab='%ACCBIN_STATE%';if($ab -like 'bins=bad,*'){ck 'CRIT' 'Accessibility binary REPLACED (Section 17)' 'Section 17 names the program and what is wrong with it. Run: sfc /scannow or restore from WinRE.'}elseif($ab -like 'bins=odd,*'){ck 'WARN' 'Accessibility binary without the name and signer Windows gives it (Section 17)' 'It may have been swapped. Run: sfc /scannow, then audit again'}elseif($ab -like 'bins=missing,*'){ck 'WARN' 'Accessibility binary MISSING (Section 17)' 'Windows ships it. Run: sfc /scannow'}elseif($ab -like 'bins=ok,*'){ck 'PASS' 'All accessibility binaries present are the programs Windows ships under those names'}else{ck 'INFO' 'Accessibility binaries: NOT graded -- Section 17 could not read them'} >> "%PSRUN%"
echo $sk='%STICKY_STATE%';if($sk -like 'sticky=on*'){ck 'WARN' 'Sticky Keys shortcut enabled at the logon screen - Section 13' 'Shift x5 opens it before anyone signs in. Settings: Accessibility, Keyboard, Sticky Keys shortcut OFF; the remediation script turns it off at the logon screen.'}elseif($sk -like 'sticky=off*'){ck 'PASS' 'Sticky Keys shortcut disabled at the logon screen - Section 13'}elseif($sk -like 'sticky=deferred*'){ck 'INFO' 'Sticky Keys: NOT graded -- deferred, needs admin - Section 13'}else{ck 'INFO' 'Sticky Keys: NOT graded -- Section 13 could not read the logon screen setting'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== DISK HEALTH ===================================================
echo sec 'DISK HEALTH  (Pre-flight INIT 14)' >> "%PSRUN%"
echo if($sw -eq '1'){ck 'WARN' 'SMART failure on one or more drives' 'Back up all data NOW. See SmartData\ folder. Replace failing drive before continuing.'}elseif($sg -eq '1'){ck 'INFO' 'Drive health: NOT graded -- Windows did not report the drives'' health (Pre-flight INIT 14)'}else{ck 'PASS' 'All drives report healthy SMART status'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== CTI IOC SWEEP ================================================
echo sec 'CTI IOC SWEEP  (Section 18 - SENTINEL-X)' >> "%PSRUN%"
echo $iocHits='%IOC_HITS%' >> "%PSRUN%"
echo $iocGaps='%IOC_GAPS%' >> "%PSRUN%"
echo if([int]$iocHits -gt 0){ck 'WARN' "CTI IOC sweep: $iocHits category matches found" 'Review Section 18. An IOC CATEGORY match is a lead to check, not proof of compromise -- Section 18 grades each hit on its own line.'}elseif([int]$iocGaps -ne 0){ck 'INFO' 'CTI IOC sweep: no matches in the categories checked, but not every check could run (Section 18)' 'Not an all-clear: read the NOT performed and SKIPPED lines in Section 18.'}else{ck 'PASS' 'CTI IOC sweep: no threat indicator matches across all categories'} >> "%PSRUN%"
echo. >> "%PSRUN%"

:: ===== COMPOSE AND OUTPUT SUMMARY ====================================
echo $bar = '#' * 70 >> "%PSRUN%"
rem THE HEADER DERIVES FROM THE LEDGER, not from the tile counters.
rem A field report headed "0 CRITICAL / 3 WARNING / 30 PASSED" and ended
rem "FINDINGS COUNTED: 7". The tiles below are a curated highlights view, so
rem the counters ck increments describe the DASHBOARD, not the audit -- and
rem the divergence ran both ways: one tile WARNING (Sticky Keys) was not a
rem counted finding at all, and five counted findings had no tile. A reader
rem cannot act on a tool whose first line disagrees with its last one, so the
rem CRITICAL and WARNING halves now come from the same ledger that feeds
rem FINDINGS COUNTED and the exit code. The third number stays a tile count
rem and now says so.
rem The ledger load is hoisted here from the trigger block below, which still
rem needs it; it is loaded once and both uses read the same array.
echo $ldg=@(); if($lgp -and (Test-Path -LiteralPath $lgp^)){ $ldg=@(Get-Content -LiteralPath $lgp -EA SilentlyContinue^) } >> "%PSRUN%"
echo $lc=@($ldg ^| Where-Object { $_ -like 'CRITICAL^|*' }^).Count >> "%PSRUN%"
echo $lw=@($ldg ^| Where-Object { $_ -like 'WARNING^|*' }^).Count >> "%PSRUN%"
echo $status = if($lc -gt 0){'ACTION REQUIRED  --  '+$lc+' CRITICAL  /  '+$lw+' WARNING  --  '+$pa+' DASHBOARD CHECKS PASSED'}elseif($lw -gt 0){'REVIEW RECOMMENDED  --  0 CRITICAL  /  '+$lw+' WARNING  --  '+$pa+' DASHBOARD CHECKS PASSED'}else{'NO FINDINGS COUNTED  --  '+$pa+' DASHBOARD CHECKS PASSED  --  not a statement that the system is clean'} >> "%PSRUN%"
echo '' >> "%PSRUN%"
echo $bar >> "%PSRUN%"
echo '##' >> "%PSRUN%"
echo ('##  SECURITY AUDIT SUMMARY  --  ' + $env:COMPUTERNAME) >> "%PSRUN%"
echo ('##  ' + (Get-Date -Format 'yyyy-MM-dd  HH:mm:ss')) >> "%PSRUN%"
echo '##' >> "%PSRUN%"
echo ('##  ' + $status) >> "%PSRUN%"
echo '##' >> "%PSRUN%"
echo $bar >> "%PSRUN%"
echo foreach ($line in $r) { $line } >> "%PSRUN%"
echo '' >> "%PSRUN%"
echo $bar >> "%PSRUN%"
rem A counted finding with no tile must not read "No compromise indicators".
echo if ($cr -gt 0 -or $lc -gt 0) { >> "%PSRUN%"
echo '  NEXT STEPS -- CRITICAL issues found:' >> "%PSRUN%"
echo '  1. Isolate this machine from the network NOW' >> "%PSRUN%"
echo '  2. Do NOT reboot -- volatile RAM evidence will be lost' >> "%PSRUN%"
echo '  3. Image the drive before any remediation (forensic preservation)' >> "%PSRUN%"
echo '  4. Then apply the Fix listed next to each CRITICAL item above, or beside the finding in its section' >> "%PSRUN%"
echo '  5. Report nation-state indicators to CISA: cisa.gov/report' >> "%PSRUN%"
echo } elseif ($wa -gt 0 -or $lw -gt 0) { >> "%PSRUN%"
echo '  NEXT STEPS -- No compromise indicators in the checks that ran. Apply these improvements:' >> "%PSRUN%"
echo '  1. Apply the Fix listed next to each WARNING above, or beside the finding in its section' >> "%PSRUN%"
echo '  2. Priority: Credential ^> Defender ^> Attack Surface ^> Hardening' >> "%PSRUN%"
echo '  3. Re-run this audit after fixing to confirm clean' >> "%PSRUN%"
echo } else { >> "%PSRUN%"
echo '  No issues surfaced by the checks that ran. That is not proof the system is clean -- read the READ THIS FIRST block at the top of this report.' >> "%PSRUN%"
echo '  Recommendation: re-run this audit monthly.' >> "%PSRUN%"
echo } >> "%PSRUN%"
echo $bar >> "%PSRUN%"
echo '' >> "%PSRUN%"
echo if ($cr -gt 0) { 'CRIT' ^| Out-File $scf -Encoding ASCII } elseif ($wa -gt 0) { 'WARN' ^| Out-File $scf -Encoding ASCII } else { 'OK' ^| Out-File $scf -Encoding ASCII } >> "%PSRUN%"
echo ($cr + $wa) ^| Out-File $scnt -Encoding ASCII >> "%PSRUN%"

:: ---- Emit runnable fix commands for known findings -----------------
:: Scans $r (the rendered findings) and appends PS commands to $rem
:: for every finding with a safe, reversible auto-fix. Manual-only
:: findings (Winlogon tamper, IFEO hijack, ransomware IOCs, etc.) are
:: intentionally excluded.
rem addfix/addenforce take an UNDO command. A fix with no safe reversal must
rem pass '''' and the generated line says so -- the gap is stated, never silent.
rem '# FIX: ' is a machine-readable marker: the counter and report_html both key
rem on it, so a fix can never be silently uncounted because its verb is missing
rem from a hand-maintained prefix list (that bug shipped once already).
echo function remwrite($f,$tag,$cmd,$undo){ Add-Content -LiteralPath $f -Value ('# FIX: '+$tag); Add-Content -LiteralPath $f -Value $cmd; if($undo){ Add-Content -LiteralPath $f -Value ('# UNDO: '+$undo) } else { Add-Content -LiteralPath $f -Value '# UNDO: none -- this is a security improvement; reverse it manually only if it breaks something' }; Add-Content -LiteralPath $f -Value ''; if($undo){ Add-Content -LiteralPath $und -Value ('# reverses: '+$tag); Add-Content -LiteralPath $und -Value $undo; Add-Content -LiteralPath $und -Value '' } } >> "%PSRUN%"
echo function addfix($tag,$cmd,$undo){ remwrite $rem $tag $cmd $undo } >> "%PSRUN%"
echo function addenforce($tag,$cmd,$undo){ remwrite $enf $tag $cmd $undo } >> "%PSRUN%"
rem Ledger-driven triggers. SECTION+CODE is NOT unique (9/T1562.001 is used
rem twice), so a trigger also matches a substring of the MESSAGE -- which is a
rem fixed literal at the call site, not rendered prose full of live values.
echo function led($sev,$sec,$code,$msg){ [bool](@($ldg ^| Where-Object { $_ -like ($sev+'^|'+$sec+'^|'+$code+'^|*'^) -and $_ -like ('*'+$msg+'*'^) }^).Count^) } >> "%PSRUN%"
echo $joined = ($r -join "`n") >> "%PSRUN%"
rem LSASS PPL is deliberately NOT auto-queued: RunAsPPL=1 writes a UEFI variable that
rem the registry cannot undo, and RunAsPPL=2 is only enforced on Win11 22H2+. An
rem irreversible change on the authentication path is advice, not an auto-fix.
echo if(led 'CRITICAL' '12' 'T1003.001' 'WDigest enabled'){ addfix 'Disable WDigest plaintext credential cache (reboot required)' "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\SecurityProviders\WDigest' -Name UseLogonCredential -Value 0 -Type DWord -Force" '' } >> "%PSRUN%"
rem One line per level, so each UNDO is a literal: it restores the level this audit read.
echo $cs2='%CRED_STATE%' >> "%PSRUN%"
echo if((led 'WARNING' '12' 'T1550.002' 'NTLMv1/LM permitted') -and $cs2 -like '*,level=0'){ addfix 'Harden NTLM to NTLMv2-only -- can break sign-in to older NAS boxes and printers that only speak NTLMv1, so test first' "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LmCompatibilityLevel -Value 5 -Type DWord -Force" 'Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LmCompatibilityLevel -Value 0 -Type DWord -Force' } >> "%PSRUN%"
echo if((led 'WARNING' '12' 'T1550.002' 'NTLMv1/LM permitted') -and $cs2 -like '*,level=1'){ addfix 'Harden NTLM to NTLMv2-only -- can break sign-in to older NAS boxes and printers that only speak NTLMv1, so test first' "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LmCompatibilityLevel -Value 5 -Type DWord -Force" 'Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LmCompatibilityLevel -Value 1 -Type DWord -Force' } >> "%PSRUN%"
echo if((led 'WARNING' '12' 'T1550.002' 'NTLMv1/LM permitted') -and $cs2 -like '*,level=2'){ addfix 'Harden NTLM to NTLMv2-only -- can break sign-in to older NAS boxes and printers that only speak NTLMv1, so test first' "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa' -Name LmCompatibilityLevel -Value 5 -Type DWord -Force" 'Set-ItemProperty -Path HKLM:\SYSTEM\CurrentControlSet\Control\Lsa -Name LmCompatibilityLevel -Value 2 -Type DWord -Force' } >> "%PSRUN%"
echo if(led 'CRITICAL' '8' 'T1562.004' 'Windows Firewall disabled'){ addfix 'Enable all Windows Firewall profiles' "Set-NetFirewallProfile -All -Enabled True" '' } >> "%PSRUN%"
echo if(led 'CRITICAL' '8' 'T1562.004' 'Windows Firewall service mpssvc not running'){ addfix 'Start the Windows Defender Firewall service and set it to start automatically' 'Set-Service -Name mpssvc -StartupType Automatic; Start-Service -Name mpssvc' '' } >> "%PSRUN%"
echo if((led 'CRITICAL' '10' 'T1210' 'SMBv1 enabled') -or (led 'WARNING' '10' 'T1210' 'SMBv1 server component installed')){ addfix 'Disable SMBv1 (EternalBlue mitigation)' "Disable-WindowsOptionalFeature -Online -FeatureName SMB1Protocol -NoRestart" '' } >> "%PSRUN%"
echo if($joined -match 'PowerShell v2 ENABLED'){ addfix 'Disable PowerShell v2 (AMSI downgrade mitigation)' "Disable-WindowsOptionalFeature -Online -FeatureName MicrosoftWindowsPowerShellV2Root -NoRestart" '' } >> "%PSRUN%"
echo if(led 'WARNING' '10' 'T1021.001' 'RDP enabled without NLA'){ addfix 'Require Network Level Authentication for RDP' "Set-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server\WinStations\RDP-Tcp' -Name UserAuthentication -Value 1 -Type DWord -Force" '' } >> "%PSRUN%"
echo if(led 'WARNING' '10' 'T1021.006' 'WinRM running'){ addfix 'Stop and disable WinRM' "Stop-Service WinRM -Force; Set-Service WinRM -StartupType Disabled" 'Set-Service WinRM -StartupType Automatic; Start-Service WinRM' } >> "%PSRUN%"
echo if(led 'CRITICAL' '13' 'T1548.002' 'UAC disabled'){ addfix 'Re-enable UAC (reboot required)' "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name EnableLUA -Value 1 -Type DWord -Force" '' } >> "%PSRUN%"
echo if(led 'WARNING' '13' 'T1548.002' 'UAC elevates without prompting'){ addfix 'Restore UAC prompt on secure desktop' "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -Name ConsentPromptBehaviorAdmin -Value 2 -Type DWord -Force" '' } >> "%PSRUN%"
echo if(led 'WARNING' '13' 'T1553.006' 'testsigning enabled'){ addfix 'Disable test-signing (re-enforce driver signatures)' "bcdedit /set testsigning off" 'bcdedit /set testsigning on' } >> "%PSRUN%"
echo if(led 'WARNING' '11' 'T1562.002' 'Script Block Logging not enabled'){ addfix 'Enable PowerShell Script Block Logging' "New-Item -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Force | Out-Null; Set-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging' -Name EnableScriptBlockLogging -Value 1 -Type DWord -Force" 'Remove-ItemProperty -Path ''HKLM:\SOFTWARE\Policies\Microsoft\Windows\PowerShell\ScriptBlockLogging'' -Name EnableScriptBlockLogging -EA SilentlyContinue' } >> "%PSRUN%"
echo if(led 'CRITICAL' '5' 'T1546.010' 'AppInit_DLLs set'){ addfix 'Clear AppInit_DLLs (remove DLL injection vector)' "Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name AppInit_DLLs -Value '' -Force; Set-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Windows' -Name LoadAppInit_DLLs -Value 0 -Type DWord -Force" '' } >> "%PSRUN%"
rem TEMPORARY WIDENING, and it must come out. CLAUDE.md says a fix triggers
rem off the LEDGER, and prose matching is the weaker pattern that rule exists
rem to retire. But the ledger row is currently NOT being written: the owner's
rem 2026-09-06 21:59 run printed the Sticky Keys WARNING, the section had a
rem row only for BitLocker, and moving this trigger to led alone dropped the
rem fix from the remediation script entirely -- 3 commands became 2. Losing a
rem fix the owner had is worse than triggering off prose, so it fires on
rem EITHER source until the raise works. addfix is called once inside one if,
rem so the -or cannot queue it twice.
rem tests\assert_printed_findings_raised.ps1 fails the build while the ledger
rem row is missing, so this cannot be quietly forgotten.
echo if(led 'WARNING' '13' 'T1546.008' 'Sticky Keys shortcut enabled'){ $skl=$(if($sk -match 'lf=(\d+)'){$matches[1]}else{'-'}); $sku=$(if($sk -match 'uf=(\d+)'){$matches[1]}else{'-'}); $skk='Registry::HKEY_USERS\.DEFAULT\Control Panel\Accessibility\StickyKeys'; $skc='HKCU:\Control Panel\Accessibility\StickyKeys'; $skundo=$(if($skl -eq '-'){'Remove-ItemProperty -LiteralPath '''+$skk+''' -Name Flags -EA SilentlyContinue'}else{'Set-ItemProperty -LiteralPath '''+$skk+''' -Name Flags -Value '''+$skl+''' -Force'}); if($sku -ne '-' -and ([int]$sku -band 4)){ $skundo+='; Set-ItemProperty -LiteralPath '''+$skc+''' -Name Flags -Value '''+$sku+''' -Force' }; addfix 'Disable the Shift-x5 Sticky Keys shortcut at the logon screen, and for this user where it is on' '$k=''Registry::HKEY_USERS\.DEFAULT\Control Panel\Accessibility\StickyKeys''; if (-not (Test-Path -LiteralPath $k)) { $null = New-Item -Path $k -Force }; $c = (Get-ItemProperty -LiteralPath $k -Name Flags -EA SilentlyContinue).Flags; if ($null -eq $c) { $c = 510 }; Set-ItemProperty -LiteralPath $k -Name Flags -Value ([string]([int]$c -band -bnot 4)) -Force; $u=''HKCU:\Control Panel\Accessibility\StickyKeys''; $c = (Get-ItemProperty -LiteralPath $u -Name Flags -EA SilentlyContinue).Flags; if ($null -ne $c -and ([int]$c -band 4)) { Set-ItemProperty -LiteralPath $u -Name Flags -Value ([string]([int]$c -band -bnot 4)) -Force }; Write-Host ''Sticky Keys itself is unchanged; only the Shift-x5 shortcut is off. Re-enable: Settings, Accessibility, Keyboard.''' $skundo } >> "%PSRUN%"
echo if(led 'WARNING' '17' 'T1090' 'netsh portproxy rules ACTIVE'){ addfix 'Review netsh portproxy rules (LISTS ONLY -- reset would delete WSL/dev forwards too)' 'netsh interface portproxy show all; Write-Host ''Delete ONLY the rule you do not recognise: netsh interface portproxy delete v4tov4 listenport=^<port^> listenaddress=^<addr^>. WSL2 and Hyper-V port forwarding look identical to this IOC.''' '' } >> "%PSRUN%"
echo if(led 'WARNING' '17' 'T1546.003' 'Non-default WMI EventFilter'){ addfix 'Review non-default WMI EventFilter subscriptions (LISTS ONLY -- deletion is manual on purpose)' 'Get-CimInstance -Namespace root/subscription -ClassName __EventFilter -EA SilentlyContinue ^| Where-Object { -not (($_.Name -eq ''SCM Event Log Filter'' -and $_.Query -like ''*MSFT_SCMEventLogEvent*'') -or ($_.Name -in @(''BVTConsumer'',''BVTFilter'',''RmAssistEventLog''))) } ^| Format-List Name,Query; Write-Host ''Review each filter above. A permanent WMI subscription is normal for management agents (ConfigMgr, Dell/HP/Lenovo, EDR). Delete one only after you know what registered it: Get-CimInstance -Namespace root/subscription -ClassName __EventFilter ^| Where-Object Name -eq ^<name^> ^| Remove-CimInstance''' '' } >> "%PSRUN%"
echo if($ab -match 'bins=[bo][ad]d,'){ addfix 'Restore corrupted system binaries' "sfc /scannow; DISM /Online /Cleanup-Image /RestoreHealth" '' } >> "%PSRUN%"
echo if(led 'CRITICAL' '9' 'T1562.001' 'Defender core protection disabled'){ addfix 'Re-enable Defender real-time protection' "Set-MpPreference -DisableRealtimeMonitoring `$false" '' } >> "%PSRUN%"
echo if($dcSigOld -match 'yes'){ addfix 'Update Defender signatures' "Update-MpSignature" '' } >> "%PSRUN%"
echo if($dcTamperOff -match 'yes'){ addfix 'Enable Defender tamper protection (via Windows Security UI)' "Write-Host 'Tamper Protection is UI-managed. Open: Windows Security > Virus and threat protection > Manage settings > Tamper Protection > On'" '' } >> "%PSRUN%"
rem ASR: the finding is report-only (Section 9, raised from its marker), so it
rem was unreachable by the prose triggers -- this is the case that motivated
rem ledger coverage. Add-MpPreference APPENDS; Set-MpPreference would replace
rem the whole array and silently wipe every other ASR rule an admin or MDM set.
rem Stage 1 is AuditMode only, and only for rules not already in Block, so a
rem rule already enforcing is never downgraded.
echo if(led 'WARNING' '9' 'T1562.001' 'ASR rules absent or not in Block mode'){ addfix 'Put the key Defender ASR rules into AUDIT mode (logs what would be blocked, blocks nothing; records prior state to ProgramData\doze_sec_asr_prior.txt)' '$k=@(''9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'',''56a863a9-875e-4185-98a7-b882c64b5ce5'',''3b576869-a4ec-4529-8536-b80a7769e899'',''92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'',''c1db55ab-c21a-4637-bb3f-a12568109d35''^); $p=Get-MpPreference; $cur=@{}; for($i=0;$i -lt @($p.AttackSurfaceReductionRules_Ids^).Count;$i++^){ $cur[([string]$p.AttackSurfaceReductionRules_Ids[$i]^).ToLowerInvariant(^)]=[int]$p.AttackSurfaceReductionRules_Actions[$i] }; $todo=@($k ^| Where-Object { $cur[$_] -ne 1 }^); if($todo^){ $sf=Join-Path $env:ProgramData ''doze_sec_asr_prior.txt''; if(-not (Test-Path -LiteralPath $sf^)^){ Set-Content -LiteralPath $sf -Value @($todo ^| ForEach-Object { $_+''=''+[int]$cur[$_] }^) }; foreach($g in $todo^){ Add-MpPreference -AttackSurfaceReductionRules_Ids $g -AttackSurfaceReductionRules_Actions AuditMode } } else { Write-Host ''All five key ASR rules are already in Block mode; nothing to do.'' }' '$sf=Join-Path $env:ProgramData ''doze_sec_asr_prior.txt''; if(Test-Path -LiteralPath $sf^){ $map=@{''0''=''Disabled'';''1''=''Enabled'';''2''=''AuditMode'';''6''=''Warn''}; foreach($ln in (Get-Content -LiteralPath $sf^)^){ $parts=$ln.Split(''=''^); $act=$map[$parts[1]]; if(-not $act^){ $act=''Disabled'' }; Add-MpPreference -AttackSurfaceReductionRules_Ids $parts[0] -AttackSurfaceReductionRules_Actions $act }; Write-Host ''ASR rules restored to the state recorded in ProgramData\doze_sec_asr_prior.txt.'' } else { Write-Host ''No doze_sec_asr_prior.txt in ProgramData, so nothing was recorded to restore. Check the current state with (Get-MpPreference^).AttackSurfaceReductionRules_Actions'' }' } >> "%PSRUN%"
echo if(led 'WARNING' '9' 'T1562.001' 'ASR rules absent or not in Block mode'){ addenforce 'Put the key Defender ASR rules into BLOCK mode -- review what audit mode logged first; may break Office add-ins and macro workflows' '$k=@(''9e6c4e1f-7d60-472f-ba1a-a39ef669e4b2'',''56a863a9-875e-4185-98a7-b882c64b5ce5'',''3b576869-a4ec-4529-8536-b80a7769e899'',''92e97fa1-2edf-4476-bdd6-9dd0b4dddc7b'',''c1db55ab-c21a-4637-bb3f-a12568109d35''^); $p=Get-MpPreference; $cur=@{}; for($i=0;$i -lt @($p.AttackSurfaceReductionRules_Ids^).Count;$i++^){ $cur[([string]$p.AttackSurfaceReductionRules_Ids[$i]^).ToLowerInvariant(^)]=[int]$p.AttackSurfaceReductionRules_Actions[$i] }; $todo=@($k ^| Where-Object { $cur[$_] -ne 1 }^); if($todo^){ $sf=Join-Path $env:ProgramData ''doze_sec_asr_prior.txt''; if(-not (Test-Path -LiteralPath $sf^)^){ Set-Content -LiteralPath $sf -Value @($todo ^| ForEach-Object { $_+''=''+[int]$cur[$_] }^) }; foreach($g in $todo^){ Add-MpPreference -AttackSurfaceReductionRules_Ids $g -AttackSurfaceReductionRules_Actions Enabled } } else { Write-Host ''All five key ASR rules are already in Block mode; nothing to do.'' }' '$sf=Join-Path $env:ProgramData ''doze_sec_asr_prior.txt''; if(Test-Path -LiteralPath $sf^){ $map=@{''0''=''Disabled'';''1''=''Enabled'';''2''=''AuditMode'';''6''=''Warn''}; foreach($ln in (Get-Content -LiteralPath $sf^)^){ $parts=$ln.Split(''=''^); $act=$map[$parts[1]]; if(-not $act^){ $act=''Disabled'' }; Add-MpPreference -AttackSurfaceReductionRules_Ids $parts[0] -AttackSurfaceReductionRules_Actions $act }; Write-Host ''ASR rules restored to the state recorded in ProgramData\doze_sec_asr_prior.txt.'' } else { Write-Host ''No doze_sec_asr_prior.txt in ProgramData, so nothing was recorded to restore. Check the current state with (Get-MpPreference^).AttackSurfaceReductionRules_Actions'' }' } >> "%PSRUN%"
echo Add-Content -LiteralPath $rem -Value '' >> "%PSRUN%"
echo Add-Content -LiteralPath $rem -Value 'if($Error.Count -gt $__errBefore){ Write-Host ((''*** {0} command(s) FAILED. The machine is now PARTLY changed. Review the errors above before re-running. ***'') -f ($Error.Count-$__errBefore)); exit 1 }' >> "%PSRUN%"
echo Add-Content -LiteralPath $rem -Value 'Write-Host ''*** All queued commands applied. Some settings need a reboot. Each change above carries an UNDO line, and the _undo.ps1 beside this file collects them. ***''; exit 0' >> "%PSRUN%"
rem Count the '# FIX: ' markers, not command verbs. The old verb list gave the
rem count a floor of 2 (the header and footer Write-Host lines matched it) and
rem disagreed with report_html, which required a preceding comment.
echo $fixCount = @(Get-Content -LiteralPath $rem ^| Where-Object { $_ -like '# FIX: *' }^).Count >> "%PSRUN%"
echo $enfCount = @(Get-Content -LiteralPath $enf -EA SilentlyContinue ^| Where-Object { $_ -like '# FIX: *' }^).Count >> "%PSRUN%"
echo if($fixCount -eq 0){ Add-Content -LiteralPath $rem -Value '# No auto-fixable findings detected. The system is either clean or the findings require manual remediation (see the report).' } >> "%PSRUN%"
echo Write-Output '' >> "%PSRUN%"
echo Write-Output '######################################################################' >> "%PSRUN%"
echo Write-Output '##  REMEDIATION SCRIPT' >> "%PSRUN%"
echo Write-Output ('##  Location : ' + $rem) >> "%PSRUN%"
echo Write-Output ('##  Fixes    : ' + $fixCount + ' auto-fix command(s) queued') >> "%PSRUN%"
rem Stage 2 and the undo script are only advertised when they hold something,
rem so a clean machine is not told to go and run two empty files.
echo if($enfCount -gt 0){ Write-Output ('##  Stage 2  : ' + $enf) ; Write-Output ('##             ' + $enfCount + ' change(s) to apply only AFTER reviewing what audit mode logged') } >> "%PSRUN%"
echo if(Test-Path -LiteralPath $und){ if(@(Get-Content -LiteralPath $und ^| Where-Object { $_ -like '# reverses:*' }^).Count -gt 0){ Write-Output ('##  Undo     : ' + $und) } } >> "%PSRUN%"
echo Write-Output '##' >> "%PSRUN%"
echo Write-Output '##  TO APPLY:' >> "%PSRUN%"
echo Write-Output '##    1. Open the script and REVIEW every command' >> "%PSRUN%"
echo Write-Output '##    2. Change $IReadAndUnderstand=$false to $true' >> "%PSRUN%"
echo Write-Output '##    3. Run from elevated PowerShell:' >> "%PSRUN%"
echo Write-Output ('##       powershell -NoProfile -ExecutionPolicy Bypass -File "' + $rem + '"') >> "%PSRUN%"
echo Write-Output '##' >> "%PSRUN%"
echo Write-Output '##  After running, re-run doze_sec to verify.' >> "%PSRUN%"
echo Write-Output '######################################################################' >> "%PSRUN%"
echo Write-Output '' >> "%PSRUN%"

:: ---- Calibrate each CLEAN verdict against the checks that could not run ----
:: A section whose checks all [SKIPPED] read exactly like one where they all
:: passed. Runs before report_format/top_findings/HTML/seal so the calibrated
:: verdict flows into every downstream artifact.
if exist "%SCRIPT_DIR%tools\section_coverage.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\section_coverage.ps1" -Report "%REPORT%" >nul 2>&1
)

:: ---- Format the report: insert section terminators for unambiguous boundaries ----
rem report_format also strips the NUL bytes wevtutil /f:text leaves in event
rem text and writes how many to a count file; the summary declares the number.
del "%TEMP%\dz_report_nul.txt" 2>nul
if exist "%SCRIPT_DIR%tools\report_format.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\report_format.ps1" -Report "%REPORT%" -NulCountFile "%TEMP%\dz_report_nul.txt" 2>nul
)
set "REPORT_NULS=0"
if exist "%TEMP%\dz_report_nul.txt" set /p REPORT_NULS=<"%TEMP%\dz_report_nul.txt"
del "%TEMP%\dz_report_nul.txt" 2>nul

:: ---- Prepend TOP FINDINGS summary so analysts see the headline issues first ----
if exist "%SCRIPT_DIR%tools\top_findings.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\top_findings.ps1" -Report "%REPORT%" 2>nul
)

:: ---- Run PS, show on screen, append to report ----------------------
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%" > "%SUMFILE%" 2>&1
if exist "%SUMFILE%" (
    type "%SUMFILE%"
    echo.>> "%REPORT%"
    type "%SUMFILE%">> "%REPORT%"
) else (
    echo  [WARNING] Live summary could not run - PWSH failed to produce output.>> "%REPORT%"
    echo  [WARNING] Check PowerShell execution policy or PWSH path.>> "%REPORT%"
    echo.
    echo  [WARN] Live summary skipped - PowerShell produced no output.
    echo  Check execution policy: Get-ExecutionPolicy -List
    echo.
)

:: Read summary exit token, update EXIT_CODE
set "SUM_RESULT=OK"
if exist "%SUMCODE%" (
    for /f "usebackq tokens=* delims=" %%a in ("%SUMCODE%") do set "SUM_RESULT=%%a"
    del "%SUMCODE%" >nul 2>&1
)
set "SUM_RESULT=%SUM_RESULT: =%"
rem Flip step 2: SUM_RESULT no longer touches the exit code -- it feeds the
rem ledger-divergence alarm below. Dashboard display is unchanged.
rem Option B consumer flip: FINDINGS COUNTED derives from the ledger
rem (tools\ledger.ps1 Summarize) -- the one file every raise writes through
rem :dz_finding. The cmd FINDINGS counter survives only as a fallback for the
rem no-ledger edge; the dashboard floor below survives as a divergence alarm.
set "LEDGER_TOTAL="
set "LEDGER_MAXSEV=NONE"
rem Summarize via a temp file + file-mode for /f, NOT an in-block backtick
rem command: a backquoted for /f inside a parenthesized block mis-parses
rem (every proven backtick for /f in this script is top-level) and silently
rem yields nothing -- caught by the flip-step-2 harness assertions.
set "LEDGERSUM=%TEMP%\AuditLedgerSum_%TIMESTAMP%.txt"
del "%LEDGERSUM%" 2>nul
if defined LEDGER if exist "%LEDGER%" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\ledger.ps1" -Mode Summarize -Path "%LEDGER%" >"%LEDGERSUM%" 2>nul
if exist "%LEDGERSUM%" (
    for /f "usebackq tokens=1* delims==" %%a in ("%LEDGERSUM%") do (
        if "%%a"=="TOTAL" set "LEDGER_TOTAL=%%b"
        if "%%a"=="MAXSEV" set "LEDGER_MAXSEV=%%b"
    )
    del "%LEDGERSUM%" 2>nul
)
if defined LEDGER_TOTAL set "FINDINGS=!LEDGER_TOTAL!"
rem Flip step 2 of 2: the exit code derives from ledger MAXSEV. The per-call
rem raise in :dz_finding tracks the same value incrementally (and covers
rem abort paths that never reach this block); these two lines make the
rem derivation explicit and authoritative. Fatal/abort codes 1/3/5/7 outrank
rem findings (LSS guards); CRITICAL outranks reboot-pending 4 as before.
if "!LEDGER_MAXSEV!"=="CRITICAL" if !EXIT_CODE! LSS 8 set "EXIT_CODE=8"
if "!LEDGER_MAXSEV!"=="WARNING" if !EXIT_CODE! LSS 2 set "EXIT_CODE=2"
rem Retired exit-code channels, kept as divergence alarms: if the report
rem census or the dashboard token says CRITICAL while the ledger does not,
rem some check prints [CRITICAL] or trips the dashboard without a matching
rem :dz_finding raise. The harness fails on these lines.
if not "!LEDGER_MAXSEV!"=="CRITICAL" (
    if !CRIT_COUNT! GTR 0 (echo  [INFO] Report has !CRIT_COUNT! [CRITICAL] line^(s^) but ledger max severity is !LEDGER_MAXSEV! -- a raise is missing; exit code unaffected.)>> "%REPORT%"
    if "!CRIT_READ!"=="0" (echo  [INFO] The report's [CRITICAL]-line census could not run, so the alarm above checked nothing this run.)>> "%REPORT%"
    if /i "!SUM_RESULT!"=="CRIT" (echo  [INFO] Dashboard verdict is CRIT but ledger max severity is !LEDGER_MAXSEV! -- a raise is missing; exit code unaffected.)>> "%REPORT%"
)
rem Reconcile FINDINGS with the dashboard's own tally. Dashboard ck checks
rem (firewall, SMBv1, RDP, ...) can raise the exit code without a section
rem incrementing FINDINGS, which printed "FINDINGS COUNTED: 0" next to a
rem non-clean exit. Floor FINDINGS to the dashboard count so the two agree.
rem A max (not a sum) avoids double-counting checks sections already tallied.
set "SUM_COUNT=0"
if exist "%SUMCOUNT%" (
    for /f "usebackq tokens=* delims=" %%a in ("%SUMCOUNT%") do set "SUM_COUNT=%%a"
    del "%SUMCOUNT%" >nul 2>&1
)
set "SUM_COUNT=%SUM_COUNT: =%"
set /a SUM_COUNT+=0 2>nul
if !SUM_COUNT! GTR !FINDINGS! (
    rem The alarm used to be gated on `if defined LEDGER_TOTAL`, but that
    rem variable is only set when the ledger file exists and yields a TOTAL --
    rem i.e. it is UNDEFINED in exactly the case this alarm is for: the
    rem dashboard saw conditions and the ledger holds nothing at all. The
    rem flooring below ran either way, so the worst divergence was the one
    rem silently corrected. Report both cases, and name the empty-ledger one
    rem for what it is.
    if defined LEDGER_TOTAL (
        echo  [INFO] Dashboard tallied !SUM_COUNT! condition^(s^) but the ledger holds !FINDINGS! -- an in-section raise is missing; floored to the dashboard tally.
    ) else (
        echo  [INFO] Dashboard tallied !SUM_COUNT! condition^(s^) but the findings ledger is EMPTY or unreadable -- no section raised anything, so every verdict on this run derives from the dashboard fallback rather than the ledger. Treat the section verdicts with caution and report this.
    )>> "%REPORT%"
    set "FINDINGS=!SUM_COUNT!"
)
if exist "%SUMFILE%" del "%SUMFILE%" >nul 2>&1

echo.
echo ====================================================================
if "%EXIT_CODE%"=="0" echo  %C_BOLD%%C_GREEN%RESULT: No issues found in the checks that ran.%C_RESET% See COVERAGE ^& CONFIDENCE and READ THIS FIRST in the report -- a clean result is not a safety guarantee.
if "%EXIT_CODE%"=="2" echo  %C_BOLD%%C_YELLOW%RESULT: Issues found. See SUMMARY at end of report.%C_RESET%
if "%EXIT_CODE%"=="8" echo  %C_BOLD%%C_RED%RESULT: CRITICAL findings. Treat as incident response. See SUMMARY.%C_RESET%
echo  Report : %REPORT%
echo ====================================================================
echo.


:: ====================================================================
:: END OF AUDIT - Exit handler
:: ====================================================================
:end_script

rem ATT&CK coverage matrix -- auto-derived from the audits own technique
rem references and annotated with what fired this run. Informational; raises
rem no finding. Placed just before COVERAGE & CONFIDENCE.
if "%EXEC_BLOCKED%"=="0" if exist "%SCRIPT_DIR%tools\attack_matrix.ps1" (
    echo.>> "%REPORT%"
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\attack_matrix.ps1" -SourceDir "%SCRIPT_DIR%." -Report "%REPORT%" -Ledger "%LEDGER%">> "%REPORT%" 2>&1
)
rem Tier 0 COVERAGE & CONFIDENCE block -- reads the finished report and
rem states how much was actually covered, so a clean pass is never read as
rem a safety guarantee. Top-level call, no nesting.
if "%EXEC_BLOCKED%"=="0" if exist "%SCRIPT_DIR%tools\report_safety.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\report_safety.ps1" -Mode Coverage -Report "%REPORT%">> "%REPORT%" 2>&1
)
echo ====================================================================>> "%REPORT%"
(echo  EXIT CODE: %EXIT_CODE%)>> "%REPORT%"
(echo  FINDINGS COUNTED: %FINDINGS%)>> "%REPORT%"
if not "%REPORT_NULS%"=="0" echo  REPORT HYGIENE: %REPORT_NULS% NUL bytes removed from event-log text -- wevtutil /f:text emits NUL-terminated fields; the report is plain text again.>> "%REPORT%"
if not defined LEDGER_MAXSEV set "LEDGER_MAXSEV=NONE"
(echo  LEDGER MAXSEV: %LEDGER_MAXSEV%)>> "%REPORT%"
echo  0=Success  1=Error  2=Warning  3=UnsupportedOS  4=RebootPending  5=RanFromTEMP  6=PartialNoAdmin  7=VTIntegrityFail  8=CriticalFindings>> "%REPORT%"
if "%EXIT_CODE%"=="0" echo  STATUS: No issues in the checks that ran. NOT a proof of safety -- see COVERAGE ^& CONFIDENCE below and READ THIS FIRST at the top.>> "%REPORT%"
if "%EXIT_CODE%"=="1" if "%EXEC_BLOCKED%"=="1" if not "%DZ_GUARD_BLIND%"=="1" echo  STATUS: Nothing was audited -- PowerShell will not run the audit's helper scripts here. See the top of this report.>> "%REPORT%"
if "%EXIT_CODE%"=="1" if "%DZ_GUARD_BLIND%"=="1" echo  STATUS: Nothing was audited -- the output folder C:\SecurityAudit was not checked. See the top of this report.>> "%REPORT%"
if "%EXIT_CODE%"=="1" if not "%EXEC_BLOCKED%"=="1" echo  STATUS: Fatal error. Check console output above for details.>> "%REPORT%"
if "%EXIT_CODE%"=="2" echo  STATUS: Audit complete with warnings. Review [WARNING] items in report.>> "%REPORT%"
if "%EXIT_CODE%"=="3" echo  STATUS: Unsupported OS. Use -dev switch to override.>> "%REPORT%"
if "%EXIT_CODE%"=="4" if "%REBOOT_AGE%"=="stale" echo  STATUS: Reboot-pending flags that survived the last boot -- Section 1 lists what is queued.>> "%REPORT%"
if "%EXIT_CODE%"=="4" if not "%REBOOT_AGE%"=="stale" echo  STATUS: Reboot pending. Restart, not Shut down, and re-run the audit.>> "%REPORT%"
if "%EXIT_CODE%"=="5" echo  STATUS: Script ran from TEMP directory. Move script and re-run.>> "%REPORT%"
if "%EXIT_CODE%"=="8" echo  STATUS: Audit complete -- CRITICAL findings present. Review [CRITICAL] items NOW.>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

:: Delete the RunOnce resume entry on EVERY exit that reaches this block. Every
:: path that gets here is a run that ENDED; the entry exists to restart a run
:: that did not (reboot or crash mid-run), and that is the only run it must
:: outlive. This used to run only for exit 0/2/8 (noAdmin: 0/2/6/8): a run that
:: completed with a reboot pending (exit 4 -- every run on the owner's laptop)
:: or a VirusTotal self-check failure (7) left the entry behind, and the audit
:: would have launched itself with -resume at the next logon.
:: Say whether the entry was still there. Windows deletes a RunOnce value
:: BEFORE it runs it, so an entry gone by now ran during this audit (someone
:: signed in; the run lock made that second audit stand down) or was removed.
:: CI reads this line: only an entry still present at exit was there when
:: Section 5 read the Run keys, and must have been listed as the audit's own.
if "%RUNONCE_CREATED%"=="1" (
    reg query "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" >nul 2>&1
    if errorlevel 1 (
        echo  RUNONCE RESUME ENTRY: already gone at exit -- Windows deletes a RunOnce value before running it, so it ran during this audit when someone signed in, or something removed it.>> "%REPORT%"
    ) else (
        echo  RUNONCE RESUME ENTRY: present at exit, and removed now.>> "%REPORT%"
    )
)
reg delete "HKCU\Software\Microsoft\Windows\CurrentVersion\RunOnce" /v "*%SCRIPT_NAME%_resume" /f >nul 2>&1

:: Clean up temp PS1 file
if exist "%PSRUN%" del "%PSRUN%" >nul 2>&1

:: Screen summary
echo.
echo %C_BOLD%====================================================================%C_RESET%
echo  %C_BOLD%%C_WHITE%AUDIT COMPLETE%C_RESET%
if "%EXIT_CODE%"=="0" echo  Exit code  : %C_GREEN%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="1" echo  Exit code  : %C_RED%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="2" echo  Exit code  : %C_YELLOW%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="3" echo  Exit code  : %C_YELLOW%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="4" echo  Exit code  : %C_YELLOW%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="5" echo  Exit code  : %C_RED%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="7" echo  Exit code  : %C_RED%%EXIT_CODE%%C_RESET%
if "%EXIT_CODE%"=="8" echo  Exit code  : %C_RED%%EXIT_CODE%%C_RESET%
echo  %C_DIM%0=Success  1=Error  2=Warning  3=UnsupportedOS  4=Reboot  5=TEMP  6=PartialNoAdmin  7=VTfail  8=Critical%C_RESET%
echo  Report     : %C_CYAN%%REPORT%%C_RESET%
echo  HTML Report: %C_CYAN%%REPORT_HTML%%C_RESET%
if exist "%REMEDIATION%" (
    echo  %C_BOLD%%C_YELLOW%^>^> REMEDIATION: %REMEDIATION%%C_RESET%
    echo  %C_DIM%   Review every line, set $IReadAndUnderstand=$true, then run as admin%C_RESET%
)
if "%SMART_WARN%"=="1" echo  %C_BOLD%%C_RED%SMART WARN : Drive health issue detected - back up data immediately%C_RESET%
if "%EXIT_CODE%"=="2"  echo  %C_YELLOW%WARNINGS   : Review all [WARNING] entries in the report%C_RESET%
echo %C_BOLD%====================================================================%C_RESET%

:: ---- Changes made to this system ------------------------------------
if "%SCRIPT_CHANGED%"=="1" (
    echo.
    echo ====================================================================
    echo  CHANGES MADE TO THIS SYSTEM BY THE AUDIT SCRIPT:
    echo ====================================================================
    if exist "%CHANGELOG%" (
        type "%CHANGELOG%"
    ) else (
        echo  [INFO] No change log file found.
    )
    echo.
    echo  Full change log : %CHANGELOG%
    echo  Undo script     : %UNDO_BAT%
    echo  Run Undo script AS ADMINISTRATOR to reverse boot menu changes.
    echo ====================================================================
    echo.
    rem Append changelog to report as well
    echo.>> "%REPORT%"
    echo ====================================================================>> "%REPORT%"
    echo  CHANGES MADE TO THIS SYSTEM BY THE AUDIT SCRIPT>> "%REPORT%"
    echo ====================================================================>> "%REPORT%"
    if exist "%CHANGELOG%" type "%CHANGELOG%">> "%REPORT%"
    echo  Undo script: %UNDO_BAT%>> "%REPORT%"
    echo ====================================================================>> "%REPORT%"
) else (
    echo.
    echo  No system changes were made by this audit run.
    if "%RUNONCE_CREATED%"=="1" echo  The temporary RunOnce resume entry from INIT 8 was created and removed at exit.
    echo.
)

:: Finalize undo bat (only if something was changed)
if "%SCRIPT_CHANGED%"=="1" (
    echo.>> "%UNDO_BAT%"
    echo echo All undo operations complete.>> "%UNDO_BAT%"
    echo pause>> "%UNDO_BAT%"
)
echo.

:: ====================================================================
:: GENERATE HTML REPORT
:: ====================================================================
rem ---- Tamper-evidence guidance, then the seal ------------------------
rem Appended BEFORE the digest is computed (it is static text, so there is no
rem circularity) and before the HTML is generated from this file.
echo.>> "%REPORT%"
echo ====================================================================>> "%REPORT%"
echo   KEEPING THIS REPORT TRUSTWORTHY>> "%REPORT%"
echo   ------------------------------------------------------------------>> "%REPORT%"
echo   This file was written to the machine it audited. If that machine is>> "%REPORT%"
echo   compromised, whoever compromised it can edit this report -- remove the>> "%REPORT%"
echo   finding that names their implant, change a verdict -- and nothing in>> "%REPORT%"
echo   the file itself would show it.>> "%REPORT%"
echo.>> "%REPORT%"
echo   COPY THIS REPORT OFF THIS DEVICE NOW, before remediating anything.>> "%REPORT%"
echo   Remediation destroys evidence; so does an attacker who notices you>> "%REPORT%"
echo   looking. A copy on a phone, a USB stick or an email to yourself is>> "%REPORT%"
echo   enough.>> "%REPORT%"
echo.>> "%REPORT%"
echo   A SHA256 digest of this report was printed on screen when the audit>> "%REPORT%"
echo   finished and written alongside it as SecurityReport_*.sha256. Verify>> "%REPORT%"
echo   at any time with:>> "%REPORT%"
echo       Get-FileHash '^<this file^>' -Algorithm SHA256>> "%REPORT%"
echo   and compare. A mismatch means the file changed after the audit.>> "%REPORT%"
echo.>> "%REPORT%"
echo   THE LIMIT, PLAINLY: that digest proves only that this FILE has not>> "%REPORT%"
echo   changed since the audit ran. It does not prove the audit itself was>> "%REPORT%"
echo   not interfered with -- an implant with kernel access could have fed>> "%REPORT%"
echo   the audit false answers, and the digest would faithfully seal those>> "%REPORT%"
echo   false answers. It is tamper-evidence for the report, not proof the>> "%REPORT%"
echo   machine is sound.>> "%REPORT%"
echo ====================================================================>> "%REPORT%"

:: Nothing was audited: no HTML, no seal, and above all no "start notepad"
:: fallback -- a child that inherits the caller's output pipe holds it open
:: until someone closes Notepad, and field_test or CI waits forever.
if "%EXEC_BLOCKED%"=="1" goto :final_exit
echo %C_CYAN%Generating HTML report...%C_RESET%
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\report_html.ps1" -Report "%REPORT%" -HtmlPath "%REPORT_HTML%" -RemediationPath "%REMEDIATION%" 2>&1
if exist "%REPORT_HTML%" (
    echo %C_GREEN%[OK]%C_RESET% HTML report: %REPORT_HTML%
) else (
    echo %C_YELLOW%[WARN]%C_RESET% HTML generation failed. Text report available.
)

rem ---- Seal the finished reports --------------------------------------
rem Both files are complete at this point. The digests go to the console as
rem well as to the sidecar, because the sidecar lives on the same disk as the
rem report and is editable by anyone who can edit the report; what is on
rem screen (and in AuditConsole_*.log) can be photographed or sent to yourself
rem immediately, which is what makes it useful.
if exist "%SCRIPT_DIR%tools\report_seal.ps1" (
    "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\report_seal.ps1" -Report "%REPORT%" -HtmlReport "%REPORT_HTML%"
) else (
    echo %C_YELLOW%[WARN]%C_RESET% tools\report_seal.ps1 not found -- no integrity digest was produced for this report.
)
if exist "%REPORT_HTML%" (
    echo Opening HTML report...
    start "" "%REPORT_HTML%"
) else (
    if exist "%REPORT%" (
        echo Opening text report...
        start "" notepad "%REPORT%"
    )
)

:: endlocal and exit /b MUST be on one line.
:: cmd.exe expands %EXIT_CODE% before executing, so the value is
:: captured before endlocal clears all setlocal variables.
:: Splitting them onto two lines means exit /b sees an empty var.
:final_exit
:: Release the run locks this audit holds -- only a lock that still carries
:: this run's token, never one another run replaced.
if "%DZ_LOCKED%"=="1" (
    findstr /c:"token=%DZ_LOCK_ID%;" "%DZ_LOCK%" >nul 2>&1 && del "%DZ_LOCK%" >nul 2>&1
    findstr /c:"token=%DZ_LOCK_ID%;" "%DZ_LOCK2%" >nul 2>&1 && del "%DZ_LOCK2%" >nul 2>&1
)
if defined DZ_LOCK_NOTE del "%DZ_LOCK_NOTE%" >nul 2>&1
:: If invoked via the self-tee wrapper, write our real EXIT_CODE to the file
:: the parent reads -- otherwise the parent's exit /b reflects Tee-Object's
:: exit code, not ours, masking documented codes 0/2/3/4/5/7. (closes #96)
if defined DOZE_EXIT_FILE 2>nul >"%DOZE_EXIT_FILE%" echo %EXIT_CODE%
endlocal & exit /b %EXIT_CODE%

:: ====================================================================
:: MINIMAL EXIT for pre-audit guard failures (ran-from-TEMP, missing
:: tools\ folder, PowerShell absent, non-admin). At these points no usable
:: report exists yet, so the full :end_script handler must NOT run: it would
:: invoke report_html.ps1 with %PWSH% undefined (an empty-quoted command) and
:: hit `start "" notepad "%REPORT%"` -- and because `if exist "NUL"` is always
:: true in cmd, a stubbed REPORT=NUL used to pop Notepad on the NUL device.
:: This handler skips all of that: it just records the code for the self-tee
:: parent and exits. Placed after :final_exit so it is never reached by
:: fall-through.
:fatal_preinit_exit
:: Release the run locks this audit holds -- only a lock that still carries
:: this run's token, never one another run replaced.
if "%DZ_LOCKED%"=="1" (
    findstr /c:"token=%DZ_LOCK_ID%;" "%DZ_LOCK%" >nul 2>&1 && del "%DZ_LOCK%" >nul 2>&1
    findstr /c:"token=%DZ_LOCK_ID%;" "%DZ_LOCK2%" >nul 2>&1 && del "%DZ_LOCK2%" >nul 2>&1
)
if defined DZ_LOCK_NOTE del "%DZ_LOCK_NOTE%" >nul 2>&1
echo.
echo  Exit code: %EXIT_CODE% -- audit did not run.
if defined DOZE_EXIT_FILE 2>nul >"%DOZE_EXIT_FILE%" echo %EXIT_CODE%
endlocal & exit /b %EXIT_CODE%

:: ====================================================================
:: :dz_section_clean -- set DZ_SEC_CLEAN=1 when the ledger holds no finding
:: for section %1, else 0 (finding #4 Option B, flip step 1 of 2). Section
:: verdicts derive from the ledger here. A missing ledger file means no
:: :dz_finding call fired, which IS the clean case -- the file is created
:: on first append. findstr /b anchors the severity field at line start,
:: so severity words inside MESSAGE text cannot false-match, and "|17|"
:: cannot collide with "|1|". Placed after the final exit; call-only.
:: ====================================================================
:dz_section_clean
:: A ledger that could not be read is not a clean section (group I1,
:: 2026-11-25). The ledger is created by the first :dz_finding append, so an
:: absent file is "nothing raised yet" ONLY while FINDINGS is 0; absent with
:: findings counted means the appends failed, and the old test read that as
:: CLEAN for every section. findstr also exits 1 for a file it cannot open,
:: so a present ledger is read with type first; exit 2 (bad syntax) is not an
:: answer either. A verdict that could not be read is
:: said and never CLEAN; it cannot be raised as a row, since the ledger is
:: what failed.
set "DZ_SEC_CLEAN=0"
if not defined LEDGER goto :dz_section_clean_unread
if not exist "%LEDGER%" if "%FINDINGS%"=="0" set "DZ_SEC_CLEAN=1"
if not exist "%LEDGER%" if "%FINDINGS%"=="0" goto :eof
if not exist "%LEDGER%" goto :dz_section_clean_unread
:: A ledger that exists but cannot be opened (held open by a scanner) makes
:: findstr exit 1, "no match": prove it is readable first.
type "%LEDGER%" >nul 2>&1 || goto :dz_section_clean_unread
findstr /b /c:"CRITICAL|%~1|" /c:"WARNING|%~1|" "%LEDGER%" >nul 2>&1
if errorlevel 2 goto :dz_section_clean_unread
if errorlevel 1 set "DZ_SEC_CLEAN=1"
goto :eof
:dz_section_clean_unread
echo [WARNING] Section %~1 verdict NOT determined -- the findings ledger could not be read, so this section is not reported CLEAN.>> "%REPORT%"
goto :eof

:: ====================================================================
:: :dz_finding -- append one finding to the ledger and apply the compat
:: FINDINGS/EXIT_CODE raise (finding #4 Option B). Converting a legacy raise
:: site to a single `call :dz_finding` is behavior-preserving. The section
:: verdicts (:dz_section_clean), FINDINGS COUNTED (Summarize rollup), and
:: the exit code (MAXSEV) all derive from %LEDGER%. The raise below is the
:: incremental form of the same derivation and covers abort paths.
:: Args: %1=severity CRITICAL^|WARNING  %2=section  %3=code (may be "")  %4="msg"
:: Placed after the final exit so it is only ever entered via `call`.
:: ====================================================================
:: ====================================================================
:: :dz_seed_rem -- write the shared safety header of a generated script.
:: Args: %1=target path  %2=one-line purpose  %3=extra guidance line
:: The three generated scripts (apply / enforce / undo) share this header
:: so the elevation assert and the colour-free guard cannot drift apart.
:: Placed after the final exit so it is only ever entered via `call`.
:: ====================================================================
:dz_seed_rem
echo # ============================================================== > "%~1"
echo # %~2 -- generated by doze_sec v%SCRIPT_VERSION% >> "%~1"
echo # Host: %COMPUTERNAME%    Generated: %date% %time% >> "%~1"
echo # ============================================================== >> "%~1"
echo # REVIEW EVERY LINE BEFORE RUNNING. Some commands reboot or >> "%~1"
echo # change security-critical settings. Run as ADMIN, from a >> "%~1"
echo # trusted PowerShell session. >> "%~1"
echo # >> "%~1"
echo # %~3 >> "%~1"
echo # >> "%~1"
echo # To enable execution, change the next line to $true. Change nothing else. >> "%~1"
echo # ============================================================== >> "%~1"
echo $IReadAndUnderstand=$false >> "%~1"
rem The guard text must be legible with NO colour: colour is stripped by
rem redirection, transcripts and high-contrast themes, and a safety message
rem that is only visible in yellow is not a safety message.
echo if(-not $IReadAndUnderstand){ Write-Host '*** ABORT -- nothing was applied. ***'; Write-Host '*** Open this file, review every command, set $IReadAndUnderstand=$true, then re-run. ***'; exit 1 } >> "%~1"
echo $__id=[Security.Principal.WindowsIdentity]::GetCurrent() >> "%~1"
echo if(-not (New-Object Security.Principal.WindowsPrincipal($__id^)^).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator^)){ Write-Host '*** ABORT -- this must run in an ELEVATED PowerShell. Nothing was applied. ***'; Write-Host '*** Run without elevation and only the per-user change would apply, leaving the machine half-fixed. ***'; exit 1 } >> "%~1"
echo $ErrorActionPreference='Continue'; $__errBefore=$Error.Count >> "%~1"
echo Write-Host '*** %~2 -- press Ctrl+C now to abort. ***'; Start-Sleep -Seconds 3 >> "%~1"
echo. >> "%~1"
goto :eof

:: Read log_clear_check.ps1's markers and state (both Section 16 paths).
:dz_logclear_read
if exist "%TEMP%\dz_logclear.txt" (
    set "_LCSEV="
    set /p _LCSEV=<"%TEMP%\dz_logclear.txt"
    if "!_LCSEV!"=="CRITICAL" call :dz_finding CRITICAL 16 T1070.001 "Security event log was cleared - evidence destruction"
    if "!_LCSEV!"=="WARNING" call :dz_finding WARNING 16 T1070.001 "Security event log cleared before the PC took its current name - image preparation shape"
    del "%TEMP%\dz_logclear.txt" 2>nul
)
if exist "%TEMP%\dz_logclear104.txt" (
    call :dz_finding WARNING 16 T1070.001 "Event log cleared (Event 104)"
    del "%TEMP%\dz_logclear104.txt" 2>nul
)
if exist "%TEMP%\dz_logclear_gap.txt" (
    rem A gap is its own row, one per log that could not be read.
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_logclear_gap.txt"
    if defined _GAPSEV call :dz_finding !_GAPSEV! 16 T1070.001 "Security-log clear check NOT performed - the Security log could not be read"
    del "%TEMP%\dz_logclear_gap.txt" 2>nul
)
if exist "%TEMP%\dz_logclear104_gap.txt" (
    set "_GAPSEV="
    set /p _GAPSEV=<"%TEMP%\dz_logclear104_gap.txt"
    if defined _GAPSEV call :dz_finding !_GAPSEV! 16 T1070.001 "System-log clear check NOT performed - the System log could not be read"
    del "%TEMP%\dz_logclear104_gap.txt" 2>nul
)
del "%TEMP%\dz_logclear_deferred.txt" 2>nul
set "_LCST="
set "_LCOK="
if exist "%TEMP%\dz_logclear_state.txt" set /p _LCST=<"%TEMP%\dz_logclear_state.txt"
del "%TEMP%\dz_logclear_state.txt" 2>nul
if defined _LCST if "!_LCST:~0,4!"=="sec=" (
    set "LOGCLEAR_STATE=!_LCST!"
    set "_LCOK=1"
)
if not defined _LCOK if exist "%SCRIPT_DIR%tools\log_clear_check.ps1" (
    rem The tool ran but wrote no verdict, or an empty or unrecognised one:
    rem refused, killed or crashed. No verdict is a raised gap, never the
    rem ungraded tile alone.
    echo [WARNING] Event-log clear check produced no verdict -- NOT performed: tools\log_clear_check.ps1 ran but wrote no usable verdict.>> "%REPORT%"
    call :dz_finding WARNING 16 T1070.001 "Event-log clear check produced no verdict - NOT performed"
)
goto :eof

:dz_finding
if defined LEDGER >>"%LEDGER%" echo %~1^|%~2^|%~3^|%~4
set /a FINDINGS+=1
if /i "%~1"=="CRITICAL" (
    if !EXIT_CODE! LSS 8 set "EXIT_CODE=8"
) else (
    if !EXIT_CODE! LSS 2 set "EXIT_CODE=2"
)
goto :eof

:dz_ttpauto_row
rem One row from tools\ttp_detect.ps1:  %1 severity or DEFERRED   %2 technique   %3 message
if /i "%~1"=="DEFERRED" set /a DEFERRED_COUNT+=1
if /i "%~1"=="DEFERRED" goto :eof
if /i "%~1"=="CRITICAL" call :dz_finding CRITICAL 18 %2 %3
if /i not "%~1"=="CRITICAL" call :dz_finding WARNING 18 %2 %3
goto :eof

:dz_polval
rem One registry setting check, through tools\policy_value_check.ps1.
rem   %1 the -Check name   %2 section   %3 technique   %4 what (quoted)
rem reg.exe exits 1 for "not set" AND for "access denied", so these checks
rem used to print "[INFO] ... not set" over a value they could not read. The
rem tool tells the two apart; its gap is a row here. A finding (dz_polval_hit)
rem is left for the caller, which knows its wording.
del "%TEMP%\dz_polval_hit.txt" 2>nul
del "%TEMP%\dz_polval_gap.txt" 2>nul
del "%TEMP%\dz_polval_done.txt" 2>nul
if not exist "%SCRIPT_DIR%tools\policy_value_check.ps1" goto :dz_polval_notool
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\policy_value_check.ps1" -Check %1>> "%REPORT%" 2>&1
if exist "%TEMP%\dz_polval_gap.txt" (
    call :dz_finding WARNING %2 %3 "%~4 NOT performed - the setting could not be read"
    del "%TEMP%\dz_polval_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_polval_done.txt" (
    echo [WARNING] %~4 produced no verdict -- NOT performed: tools\policy_value_check.ps1 did not run to its end.>> "%REPORT%"
    call :dz_finding WARNING %2 %3 "%~4 produced no verdict - NOT performed"
)
del "%TEMP%\dz_polval_done.txt" 2>nul
goto :eof
:dz_polval_notool
echo [WARNING] tools\policy_value_check.ps1 not found -- %~4 NOT performed.>> "%REPORT%"
call :dz_finding WARNING %2 %3 "%~4 NOT performed - tool missing"
goto :eof
:: ====================================================================
:: :dz_listing -- one listing through tools\system_listing.ps1 (group I2,
:: 2026-11-25). %1 mode, %2 SID or -, %3 section, %4 technique, %5 label (no
:: parentheses). Replaced netstat, net localgroup and systeminfo output read
:: through findstr on English words: empty on a non-English Windows.
:: ====================================================================
:dz_listing
if not exist "%SCRIPT_DIR%tools\system_listing.ps1" (
    echo [WARNING] %~5 listing NOT performed -- tools\system_listing.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING %3 %4 "%~5 listing NOT performed - tools\system_listing.ps1 missing"
    goto :eof
)
if "%~2"=="-" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\system_listing.ps1" -Mode %1>> "%REPORT%" 2>&1
if not "%~2"=="-" "%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\system_listing.ps1" -Mode %1 -Sid %2>> "%REPORT%" 2>&1
if exist "%TEMP%\dz_listing_gap.txt" (
    call :dz_finding WARNING %3 %4 "%~5 listing NOT performed - it could not be read"
    del "%TEMP%\dz_listing_gap.txt" 2>nul
)
if not exist "%TEMP%\dz_listing_done.txt" (
    echo [WARNING] %~5 listing produced no verdict -- NOT performed: tools\system_listing.ps1 ran but did not finish.>> "%REPORT%"
    call :dz_finding WARNING %3 %4 "%~5 listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_listing_done.txt" 2>nul
goto :eof

:: ====================================================================
:: :dz_fwrules -- one firewall rule listing through tools\firewall_rules_list.ps1
:: (group I2, 2026-11-25). %1 = InboundAllow or OutboundBlock. It replaced
:: netsh ... | findstr on English labels, empty on a non-English Windows.
:: ====================================================================
:dz_fwrules
if not exist "%SCRIPT_DIR%tools\firewall_rules_list.ps1" (
    echo [WARNING] Firewall rule listing NOT performed -- tools\firewall_rules_list.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING 8 T1562.004 "Firewall rule listing NOT performed - tools\firewall_rules_list.ps1 missing"
    goto :eof
)
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\firewall_rules_list.ps1" -View %1>> "%REPORT%" 2>&1
if exist "%TEMP%\dz_fwrules_gap.txt" (
    call :dz_finding WARNING 8 T1562.004 "Firewall rule listing NOT performed - the firewall rules could not be read"
    del "%TEMP%\dz_fwrules_gap.txt" 2>nul
)
if exist "%TEMP%\dz_fwrules_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_fwrules_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_fwrules_done.txt" (
    echo [WARNING] Firewall rule listing produced no verdict -- NOT performed: tools\firewall_rules_list.ps1 ran but did not finish.>> "%REPORT%"
    call :dz_finding WARNING 8 T1562.004 "Firewall rule listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_fwrules_done.txt" 2>nul
goto :eof

:: ====================================================================
:: :dz_seclist -- one Security-log listing through tools\event_scan_check.ps1
:: -Check SecurityList (group I2, 2026-11-25). Args: %1 ids "4698,4702",
:: %2 field names, %3 label (NO parentheses: it is expanded inside the
:: blocks below), %4 section, %5 technique. It replaced wevtutil /f:text |
:: findstr on English labels, which listed nothing on a non-English Windows
:: and nothing for a log it could not read, with no row either way. Fields
:: are read by name from each record's XML; a log that could not be read is
:: a raised gap, a standard-user refusal a counted deferral.
:: ====================================================================
:dz_seclist
del "%TEMP%\dz_seclist_gap.txt" 2>nul
del "%TEMP%\dz_seclist_deferred.txt" 2>nul
del "%TEMP%\dz_seclist_done.txt" 2>nul
if not exist "%SCRIPT_DIR%tools\event_scan_check.ps1" (
    echo [WARNING] %~3 listing NOT performed -- tools\event_scan_check.ps1 not found.>> "%REPORT%"
    call :dz_finding WARNING %4 %5 "%~3 listing NOT performed - tools\event_scan_check.ps1 missing"
    goto :eof
)
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\event_scan_check.ps1" -Check SecurityList -Ids "%~1" -Fields "%~2" -Label "%~3" -Tech %5>> "%REPORT%" 2>&1
if exist "%TEMP%\dz_seclist_gap.txt" (
    call :dz_finding WARNING %4 %5 "%~3 listing NOT performed - the Security log could not be read"
    del "%TEMP%\dz_seclist_gap.txt" 2>nul
)
if exist "%TEMP%\dz_seclist_deferred.txt" (
    set /a DEFERRED_COUNT+=1
    del "%TEMP%\dz_seclist_deferred.txt" 2>nul
)
if not exist "%TEMP%\dz_seclist_done.txt" (
    echo [WARNING] %~3 listing produced no verdict -- NOT performed: tools\event_scan_check.ps1 ran but did not finish.>> "%REPORT%"
    call :dz_finding WARNING %4 %5 "%~3 listing produced no verdict - NOT performed"
)
del "%TEMP%\dz_seclist_done.txt" 2>nul
goto :eof

:dz_evt_verdict
rem The verdict for an Event 4688 listing.
rem   %1 section   %2 technique   %3 list or labels   %4 what (quoted)
rem _WEV is wevtutil's exit and _SEL select_lines' exit, set by the caller.
rem A Security log that could not be read used to leave an empty file, the
rem listing printed nothing under its heading, and nothing said why.
if not "%_WEV%"=="0" goto :dz_evt_verdict_noread
if "%_SEL%"=="0" goto :eof
if "%_SEL%"=="1" goto :dz_evt_verdict_none
echo [WARNING] %~4 NOT performed -- the events were read, but the matcher could not run on them; select_lines exit %_SEL%.>> "%REPORT%"
call :dz_finding WARNING %1 %2 "%~4 NOT performed - the matcher could not run"
goto :eof
:dz_evt_verdict_none
if /i "%~3"=="labels" echo [INFO] No process-creation lines matched. This filter reads English field labels, so on a non-English Windows it is empty even when events exist.>> "%REPORT%"
if /i not "%~3"=="labels" echo [INFO] No matching events in the last 24 hours of process-creation records -- none at all are kept if process-creation auditing is off.>> "%REPORT%"
goto :eof
:dz_evt_verdict_noread
echo [WARNING] %~4 NOT performed -- the Security log could not be read, wevtutil exit %_WEV%.>> "%REPORT%"
call :dz_finding WARNING %1 %2 "%~4 NOT performed - the Security log could not be read"
goto :eof
:: ====================================================================
:: :dz_ps_scan -- run the staged %PSRUN% block, append its output to the
:: report, and raise ONE finding at the highest severity the block printed.
::
:: WHY: a staged block that prints [CRITICAL]/[WARNING] and is redirected
:: straight into %REPORT% never reaches the ledger, so the section verdict,
:: FINDINGS COUNTED and the exit code all understate what the block found.
:: A retrospective found ~25 checks in that state at once -- Cobalt Strike
:: named pipes, WMI subscription persistence, IFEO accessibility hijacks,
:: ransomware-extension files and more could all be printed while the
:: report's own verdict said the machine was clean. Blocks now run through
:: here, and tools\lint_unraised_findings.ps1 fails CI on any that do not.
::
:: The severity is read back from the block's own output by
:: tools\block_sev.ps1 (leading-tag parsing, so [OK]/[INFO]/[SKIPPED] lines
:: can never inflate it). A block that reports nothing raises nothing.
:: Args: %1=section  %2=code  %3="message"
:: ====================================================================
:dz_ps_scan
set "DZ_BLK=%TEMP%\dz_blk_%DOZE_LOG_TS%.txt"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%PSRUN%" > "%DZ_BLK%" 2>&1
type "%DZ_BLK%">> "%REPORT%"
if not exist "%SCRIPT_DIR%tools\block_sev.ps1" goto :dz_ps_scan_nohelper
rem READ THE GRADE THROUGH A FILE, NOT A for /f BACKTICK.
rem
rem It used to be:
rem   for /f "usebackq delims=" %%s in (`"%PWSH%" ... -Path "%DZ_BLK%" 2^>nul`) do set "DZ_BLKSEV=%%s"
rem
rem cmd runs a for /f backtick command through cmd /c, and cmd /c strips the
rem leading and trailing quote when the command line begins with one. This one
rem began with "%PWSH%", so the invocation was mangled and produced NO output.
rem The loop body never ran, DZ_BLKSEV kept its "OK" default, and the block
rem raised nothing -- on every machine, for every one of the eighteen
rem :dz_ps_scan call sites. Office macro policy, Secure Boot, AMSI-bypass
rem traces, RDP shadowing and the nation-state TTP blocks all printed findings
rem that reached neither the ledger, FINDINGS COUNTED nor the exit code. Only
rem checks carrying a marker backstop survived, and that is what masked it: the
rem ASR block raised the same message from its marker precisely WHEN the grade
rem came back OK, so its ledger row looked like proof the grader worked. (The
rem ASR check has since become tools\asr_rules_check.ps1 and no longer comes
rem through this routine.)
rem
rem Measured, not argued. On a runner, against the same file: the bare-relative
rem invocation graded WARNING and this quoted-absolute one graded OK.
rem
rem A file plus set /p is the idiom this repo already uses for markers. No
rem backticks, no cmd /c, no quote stripping.
set "DZ_SEVF=%TEMP%\dz_sev_%DOZE_LOG_TS%.txt"
"%PWSH%" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File "%SCRIPT_DIR%tools\block_sev.ps1" -Path "%DZ_BLK%" > "%DZ_SEVF%" 2>nul
rem The sentinel is what stops this failing SILENTLY again. If no grade is ever
rem read the value stays DZ_NOGRADE and is DECLARED an AUDITGAP, rather than
rem defaulting to OK -- which is indistinguishable from a genuinely clean block.
set "DZ_BLKSEV=DZ_NOGRADE"
if exist "%DZ_SEVF%" set /p DZ_BLKSEV=<"%DZ_SEVF%"
del "%DZ_SEVF%" 2>nul
del "%DZ_BLK%" 2>nul
if /i "!DZ_BLKSEV!"=="DZ_NOGRADE" goto :dz_ps_scan_ungraded
rem UNREADABLE means block_sev could not read the block output at all.
rem Treating that as OK is how three ASR warnings reached a user report
rem while the section read CLEAN: a degradation must be declared, never
rem silently converted into a clean result.
if /i "!DZ_BLKSEV!"=="UNREADABLE" goto :dz_ps_scan_ungraded
if not "!DZ_BLKSEV!"=="OK" call :dz_finding !DZ_BLKSEV! %1 %2 %3
goto :eof
:dz_ps_scan_ungraded
echo [WARNING] The block above could not be GRADED -- its output file was unreadable, so any finding in it is not counted. Re-run the audit.>> "%REPORT%"
call :dz_finding WARNING %1 AUDITGAP "Block output unreadable so its severity was not evaluated - findings in this section may be uncounted"
goto :eof
:dz_ps_scan_nohelper
:: Degrade LOUDLY. Without the helper this block's output cannot be graded, so
:: silence here would mean "no finding" -- indistinguishable from a clean
:: result, which is the failure mode the whole mechanism exists to prevent.
del "%DZ_BLK%" 2>nul
echo [WARNING] tools\block_sev.ps1 is missing -- the block above was printed but NOT graded, so any finding in it is not counted. Reinstall the full doze_sec folder.>> "%REPORT%"
call :dz_finding WARNING %1 AUDITGAP "Block severity could not be evaluated - tools\block_sev.ps1 missing; findings in this section may be uncounted"
goto :eof

