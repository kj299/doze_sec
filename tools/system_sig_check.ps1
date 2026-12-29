# system_sig_check.ps1 -- a program in System32 or SysWOW64 that is not
# Windows' own file (T1554). Section 14.
#
# WHY: system_swap_check.ps1 reads the name each program says it was built
# under, and a file can say anything. A program altered in place, or another
# file under a Windows program's name, loses Windows' own signature. Nothing
# read the signature of every program there.
#
# THE RULE (pure, in Get-SigGrade, pinned by -SelfTest). MEASURED on build
# 26100: of 1,004 programs, 994 are validly signed AND marked by Windows as
# part of the operating system (IsOSBinary); the other ten are Docker, two
# debugging tools, a Defender installer stub and a taskbar helper, and Windows
# keeps no program of those names in its component store (WinSxS).
#   * part of Windows and signed by Microsoft -> fine;
#   * no valid signature, or another company's, or a made-up Microsoft one,
#     under a name Windows has -> CRITICAL. So is a link there: Windows keeps
#     the program itself. "Has" means that the store holds a program of that
#     name. For the few it is measured to keep only in another folder
#     ($script:Elsewhere, such as setup.exe) it is a WARNING. So is a validly
#     signed file under the name of a driver program Windows brings, because
#     its maker's newer driver puts one there;
#   * really Microsoft's but not part of Windows, under a name Windows has ->
#     WARNING. "Really" is read from the certificate chain, built offline,
#     which must end at one of Microsoft's own roots. MEASURED: a made-up
#     "Microsoft Windows" reads Valid once this PC trusts its root;
#   * changed after "Microsoft Windows" signed it -> CRITICAL under any name;
#   * no valid signature, and no such name in Windows (Docker's own programs
#     are like this), or a made-up Microsoft signer -> WARNING;
#   * validly signed by anyone else -> listed as [INFO], not cleared;
#   * a program Windows can read but whose signature it cannot make sense of
#     -> WARNING;
#   * a chain that could not be judged, a file or folder that
#     could not be read, and a store that could not be listed are gaps:
#     raised, or deferred when a standard-user token was refused;
#   * NEARLY ALL failing is a different claim from some: when Windows'
#     signature catalogs do not answer, nearly every program reads as
#     unsigned. When three quarters of the programs Windows has read so, that is
#     one raised gap that names them. Files under other names do not count
#     unless the store could not be listed.
#     Planting unsigned files under Windows' own names could bring it about
#     only with some 3,000 of them, and there are not that many names.
# LIMITS: an older genuine Windows program is validly signed and passes, and
# so does another genuine Windows program under this name (the swapped-program
# check looks at that); bytes hidden in the part of a file that holds its
# signature change nothing it covers (MEASURED); one damaged catalog makes
# each program it signs read as unsigned; DLLs and subfolders are not read;
# a link under a name Windows does not have and a name ending in a space or a
# dot are judged by system_swap_check.ps1, and the sign-in screen's programs
# in Section 17. One of Microsoft's own tools under a name in $script:Expected
# is only listed, and a program of another maker under the name of a Windows
# feature that is switched off (telnet.exe) reads CRITICAL. Someone with administrator rights who also changes the
# component store gets the WARNING instead of the CRITICAL, and one who
# points Windows at another program for judging signatures can make
# anything read as valid; nothing here looks at that. A made-up signer was tried
# inside the file, not through a signature catalog. The time budget
# covers the signatures; listing the store (8 s on the runner) comes after.
#
# Cost: 83 s on the runner when nothing was in memory yet, 9 s when it was.
#
# Markers: dz_syssig_hit (CRITICAL) / _odd (WARNING) / _gap / _deferred /
# _done (written last).
#
# Usage:
#   powershell -File tools\system_sig_check.ps1 [-MarkerDir <dir>] [-Elevated 0|1]
#   powershell -File tools\system_sig_check.ps1 -SelfTest   (reads no file)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Read-only.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [int]$Elevated = -1,
    [int]$BudgetSeconds = 420,
    # Only CI changes this: scratch folders standing in for System32.
    [string[]]$Dirs,
    [switch]$SelfTest
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }

# Two Microsoft publishers sign other companies' files.
$script:ForOthers = 'CN=Microsoft (Windows Hardware Compatibility Publisher|3rd Party Application Component)'
# Graded in Section 17, by tools\accessibility_backdoor_check.ps1.
$script:SignIn = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'magnify.exe', 'narrator.exe', 'displayswitch.exe', 'atbroker.exe', 'easeofaccessdialog.exe') { [void]$script:SignIn.Add($n) }
# This many unsigned programs, and three quarters of those Windows has: the catalogs did not answer.
$script:ManyAtLeast = 40
# Programs Windows has although its component store does not (MEASURED).
$script:NotInStore = @('mrt.exe')
# Names the store holds for programs that Windows keeps in another folder and
# never in System32 or SysWOW64 themselves (MEASURED: System32\oobe,
# System32\OpenSSH, SysWOW64\InstallShield, Microsoft.NET; the last five belong
# to the built-in database, which was not installed). Products bring programs of
# these names. A fixed list, because where the store's copies are linked today
# is something replacing a file changes.
$script:Elsewhere = @('setup.exe', '_isdel.exe', 'audit.exe', 'jsc.exe', 'ssh.exe', 'ssh-add.exe', 'ssh-agent.exe', 'ssh-keygen.exe', 'ssh-keyscan.exe', 'scp.exe', 'sftp.exe', 'cl.exe', 'link.exe', 'sqlservr.exe', 'sqlwriter.exe', 'sqldumper.exe')
# Microsoft's own, not part of Windows, and expected there (MEASURED on the
# runner, whose store does not hold it; another Windows' store may). The others
# are updated apart from Windows; how they read on such a PC is NOT measured.
# Listed only when the certificate really comes from Microsoft.
$script:Expected = @('mpsigstub.exe', 'onedrivesetup.exe', 'securityhealthsystray.exe', 'securityhealthservice.exe', 'securityhealthhost.exe')
# Findings printed one by one, with dates and hash; the rest share a line.
$script:MaxLines = 40
# The certificates Microsoft's own signatures end at: Root Certificate
# Authority 2010 and 2011, and the two older ones.
$script:MsRootThumbs = @('3B1EFD3A66EA28B16697394703A72CA340A05BD5', '8F43288AD272F3103B6FB1428485EA3014C0BCFE', 'CDD4EEAE6000AC7F40C3802C171E30148030C072', 'A43489159A520F0D93D032CCAF37E7FE20A8B419')
# The chain is built from this PC's own stores and the file, never the
# network, and may end only at one of those roots, whatever else this PC trusts.
$script:DzSigChainSource = @"
using System;
using System.Runtime.InteropServices;
using System.Security.Cryptography.X509Certificates;
public static class DzSigChain {
    [StructLayout(LayoutKind.Sequential)] struct EnhKeyUsage { public uint c; public IntPtr p; }
    [StructLayout(LayoutKind.Sequential)] struct UsageMatch { public uint dwType; public EnhKeyUsage Usage; }
    [StructLayout(LayoutKind.Sequential)] struct ChainPara { public uint cbSize; public UsageMatch RequestedUsage; }
    [StructLayout(LayoutKind.Sequential)] struct EngineConfig {
        public uint cbSize; public IntPtr hRestrictedRoot; public IntPtr hRestrictedTrust; public IntPtr hRestrictedOther;
        public uint cAdditionalStore; public IntPtr rghAdditionalStore; public uint dwFlags; public uint dwUrlRetrievalTimeout;
        public uint MaximumCachedCertificates; public uint CycleDetectionModulus; public IntPtr hExclusiveRoot;
        public IntPtr hExclusiveTrustedPeople; public uint dwExclusiveFlags; }
    [DllImport("crypt32.dll", SetLastError = true)] static extern IntPtr CertOpenStore(IntPtr prov, uint enc, IntPtr hProv, uint flags, IntPtr para);
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertAddCertificateContextToStore(IntPtr store, IntPtr ctx, uint disp, IntPtr added);
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertCloseStore(IntPtr store, uint flags);
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertCreateCertificateChainEngine(ref EngineConfig cfg, out IntPtr engine);
    [DllImport("crypt32.dll")] static extern void CertFreeCertificateChainEngine(IntPtr engine);
    [DllImport("crypt32.dll", SetLastError = true)] static extern bool CertGetCertificateChain(IntPtr engine, IntPtr ctx, IntPtr time, IntPtr extra, ref ChainPara para, uint flags, IntPtr reserved, out IntPtr chain);
    [DllImport("crypt32.dll")] static extern void CertFreeCertificateChain(IntPtr chain);
    // CERT_CHAIN_CACHE_ONLY_URL_RETRIEVAL | CERT_CHAIN_DISABLE_AUTH_ROOT_AUTO_UPDATE | CERT_CHAIN_DISABLE_AIA
    public const uint Offline = 0x00000004 | 0x00000100 | 0x00002000;
    // CERT_CHAIN_DISABLE_MY_PEER_TRUST: a certificate in TrustedPeople (how a
    // sideloaded package is trusted) is not a root here.
    public const uint NoPeer = 0x00000800;
    static IntPtr MemStore(X509Certificate2Collection certs) {
        IntPtr st = CertOpenStore(new IntPtr(2), 0, IntPtr.Zero, 0, IntPtr.Zero);
        if (st == IntPtr.Zero) return st;
        if (certs != null) foreach (X509Certificate2 c in certs) { CertAddCertificateContextToStore(st, c.Handle, 4, IntPtr.Zero); }
        return st;
    }
    // The engine's error bits, and the subject and thumbprint of the
    // certificate the chain ends at; -1 when no chain could be built.
    // fileTime 0 is now.
    public static long Build(X509Certificate2 leaf, X509Certificate2Collection extra, X509Certificate2Collection roots, string eku, long fileTime, out string root, out string thumb, out long info) {
        root = ""; thumb = ""; info = 0;
        IntPtr rootStore = MemStore(roots), extraStore = MemStore(extra), engine = IntPtr.Zero, chain = IntPtr.Zero;
        IntPtr ekuStr = IntPtr.Zero, ekuArr = IntPtr.Zero, pTime = IntPtr.Zero;
        try {
            if (rootStore == IntPtr.Zero || extraStore == IntPtr.Zero) return -1;
            EngineConfig cfg = new EngineConfig();
            cfg.cbSize = (uint)Marshal.SizeOf(typeof(EngineConfig));
            cfg.dwFlags = Offline;
            cfg.hExclusiveRoot = rootStore;
            if (!CertCreateCertificateChainEngine(ref cfg, out engine) || engine == IntPtr.Zero) return -1;
            ChainPara para = new ChainPara();
            para.cbSize = (uint)Marshal.SizeOf(typeof(ChainPara));
            if (!String.IsNullOrEmpty(eku)) {
                ekuStr = Marshal.StringToHGlobalAnsi(eku);
                ekuArr = Marshal.AllocHGlobal(IntPtr.Size);
                Marshal.WriteIntPtr(ekuArr, ekuStr);
                para.RequestedUsage.dwType = 0; para.RequestedUsage.Usage.c = 1; para.RequestedUsage.Usage.p = ekuArr;
            }
            if (fileTime > 0) { pTime = Marshal.AllocHGlobal(8); Marshal.WriteInt64(pTime, fileTime); }
            if (!CertGetCertificateChain(engine, leaf.Handle, pTime, extraStore, ref para, Offline | NoPeer, IntPtr.Zero, out chain) || chain == IntPtr.Zero) return -1;
            long err = (uint)Marshal.ReadInt32(chain, 4);
            info = (uint)Marshal.ReadInt32(chain, 8);
            int cChain = Marshal.ReadInt32(chain, 12);
            if (cChain > 0) {
                IntPtr simple = Marshal.ReadIntPtr(Marshal.ReadIntPtr(chain, 16));
                int cEl = Marshal.ReadInt32(simple, 12);
                if (cEl > 0) {
                    IntPtr el = Marshal.ReadIntPtr(Marshal.ReadIntPtr(simple, 16), (cEl - 1) * IntPtr.Size);
                    using (X509Certificate2 r = new X509Certificate2(Marshal.ReadIntPtr(el, IntPtr.Size))) { root = r.Subject; thumb = r.Thumbprint; }
                }
            }
            return err;
        } finally {
            if (chain != IntPtr.Zero) CertFreeCertificateChain(chain);
            if (engine != IntPtr.Zero) CertFreeCertificateChainEngine(engine);
            if (pTime != IntPtr.Zero) Marshal.FreeHGlobal(pTime);
            if (ekuArr != IntPtr.Zero) Marshal.FreeHGlobal(ekuArr);
            if (ekuStr != IntPtr.Zero) Marshal.FreeHGlobal(ekuStr);
            if (extraStore != IntPtr.Zero) CertCloseStore(extraStore, 0);
            if (rootStore != IntPtr.Zero) CertCloseStore(rootStore, 0);
        }
    }
}
"@

function Write-Marker {
    param([string]$Name, [string]$Sev)
    if (-not $Sev) { return }
    if (-not (Test-Path -LiteralPath $MarkerDir)) {
        New-Item -ItemType Directory -Path $MarkerDir -Force -ErrorAction Stop | Out-Null
    }
    Set-Content -LiteralPath (Join-Path $MarkerDir ("dz_{0}.txt" -f $Name)) -Value $Sev -Encoding ASCII -ErrorAction Stop
}

# Anything outside plain ASCII is printed by its number, so a look-alike
# character cannot pass for a plain one.
function ConvertTo-PrintableText {
    param([string]$s)
    $sb = New-Object Text.StringBuilder
    foreach ($c in $s.ToCharArray()) {
        if ([int]$c -ge 0x20 -and [int]$c -le 0x7E) { [void]$sb.Append($c) } else { [void]$sb.Append(('<U+{0:X4}>' -f [int]$c)) }
        if ($sb.Length -gt 260) { [void]$sb.Append('...'); break }
    }
    return $sb.ToString()
}

# PURE. A FILE name as it is compared: lower case, nothing trimmed, because
# "sethc.exe " is not sethc.exe.
function Get-FileKey {
    param([string]$s)
    if (-not [regex]::IsMatch($s, '^[\x20-\x7E]*\z')) { return $s }
    return $s.ToLowerInvariant()
}

# PURE. Who signed it: 'windows' (CN is exactly Microsoft Windows) |
# 'microsoft' (Microsoft's own, another name) | 'other'.
function Get-SignerKind {
    param([string]$Subject)
    if ($Subject -cnotmatch '(^|,\s*)O=Microsoft Corporation\s*(,|\z)' -or $Subject -cmatch $script:ForOthers) { return 'other' }
    if ($Subject -cmatch '^CN=Microsoft Windows\s*,') { return 'windows' }
    return 'microsoft'
}

# PURE. Has this file a valid signature? 'valid' | 'none' | 'strange' (the file
# was read, and Windows cannot make sense of its signature) | 'unread'.
function Get-SigState {
    param($F)
    if ([string]$F.Error) { return 'unread' }
    switch -CaseSensitive ([string]$F.Status) {
        'Valid' { if ([string]$F.Signer) { return 'valid' } else { return 'unread' } }
        'NotSigned' { return 'none' }
        'HashMismatch' { return 'none' }
        'NotTrusted' { return 'none' }
        # A signer whose root this PC does not trust reads as UnknownError
        # (MEASURED); so does a file that is no program, without a signer.
        'UnknownError' { if ([string]$F.Signer) { return 'none' } else { return 'strange' } }
        'Incompatible' { return 'strange' }
        'NotSupportedFileFormat' { return 'strange' }
        default { return 'unread' }
    }
}

# PURE. One program: @{ Name; Status; Signer; Os; Root; Link; Error }. $Has: does
# Windows have a program of this name there? 'yes' | 'driver' (only as part of a
# driver it brings) | 'maybe' (it keeps one in another folder) | 'no' | 'unknown'.
# -> 'ok' | 'hit' | 'odd' | 'listed' | 'unread' | 'nostore' | 'noroot' | 'skip'.
function Get-SigGrade {
    param($F, [string]$Has)
    $driver = ($Has -ceq 'driver')
    if ($driver) { $Has = 'yes' }
    if ($F.Link) {
        switch -CaseSensitive ($Has) { 'yes' { return 'hit' } 'maybe' { return 'odd' } 'no' { return 'skip' } default { return 'nostore' } }
    }
    $s = Get-SigState $F
    if ($s -ceq 'unread') { return 'unread' }
    if ($s -ceq 'strange') { return 'odd' }
    $who = Get-SignerKind ([string]$F.Signer)
    if ($s -ceq 'none') {
        if ($Has -ceq 'yes' -or ([string]$F.Status -ceq 'HashMismatch' -and $who -ceq 'windows')) { return 'hit' }
        return 'odd'
    }
    if ($F.Os -eq $true -and $who -cne 'other') { return 'ok' }
    if ($who -cne 'other') {
        # A Microsoft name that Windows does not call its own: whose is it?
        if ([string]$F.Root -ceq 'other' -or $who -ceq 'windows') { if ($Has -ceq 'yes') { return 'hit' } else { return 'odd' } }
        if ([string]$F.Root -cne 'ms') { if ($Has -ceq 'yes') { return 'odd' } else { return 'noroot' } }
        if ($Has -ceq 'yes' -and $script:Expected -cnotcontains (Get-FileKey ([string]$F.Name))) { return 'odd' }
        if ($Has -ceq 'unknown') { return 'nostore' }
        return 'listed'
    }
    if ($driver) { return 'odd' }
    switch -CaseSensitive ($Has) { 'yes' { return 'hit' } 'maybe' { return 'odd' } 'no' { return 'listed' } default { return 'nostore' } }
}

# PURE. What is wrong with the signature, for a person.
function Get-SigWords {
    param($F)
    if ($F.Link) { return 'it is a link to another place, where Windows keeps the program itself (the link was not opened)' }
    $by = ConvertTo-PrintableText ([string]$F.Signer)
    switch -CaseSensitive ([string]$F.Status) {
        'NotSigned' { return 'it has no signature' }
        { (Get-SigState $F) -ceq 'strange' } { return ('Windows cannot make sense of its signature (' + (ConvertTo-PrintableText ([string]$F.Status)) + ')') }
        'HashMismatch' { return ('it was changed after it was signed (signer ' + $by + ')') }
        'Valid' { return ('it is validly signed, but not as part of Windows (signer ' + $by + $(if ((Get-SignerKind ([string]$F.Signer)) -cne 'other') { switch -CaseSensitive ([string]$F.Root) { 'ms' { '' } 'other' { '; the certificate does not come from Microsoft, so that name is made up' } default { '; whether the certificate comes from Microsoft could not be told' } } } else { '' }) + ')') }
        default { return ('it carries a signature this PC does not trust (' + (ConvertTo-PrintableText ([string]$F.Status)) + ', signer ' + $(if ($by) { $by } else { 'unknown' }) + ')') }
    }
}

# PURE. Does Windows have a program of this name there? $Store: @{ State =
# 'ok'|'part'|'none'; Names; Drivers }. A name found is found; one not found is 'no' only
# when every folder of the store answered.
function Get-StoreAnswer {
    param($Store, [string]$Name)
    $k = Get-FileKey $Name
    if ($script:NotInStore -ccontains $k) { return 'yes' }
    if ($null -eq $Store) { return 'unknown' }
    if ($Store.Names -and $Store.Names.Contains($k)) { if ($script:Elsewhere -ccontains $k) { return 'maybe' } else { return 'yes' } }
    if ($Store.Drivers -and $Store.Drivers.Contains($k)) { return 'driver' }
    if ([string]$Store.State -ceq 'ok') { return 'no' }
    return 'unknown'
}

# PURE. A list for a line. A long one goes on lines of its own, whole: a name
# left out is a name an intruder's junk files can push out of the report.
function Get-NameList {
    param($Items, $More, [string]$Label = '')
    $a = @($Items)
    if ($a.Count -le 40) { return ($a -join '; ') }
    if ($Label) { [void]$More.Add(('    ' + $Label + ':')) }
    for ($i = 0; $i -lt $a.Count; $i += 20) { [void]$More.Add(('    ' + (@($a[$i..([Math]::Min($i + 19, $a.Count - 1))]) -join '; '))) }
    return ('the ' + [string]$a.Count + ' on the indented lines below')
}

# PURE. $Folders: @( @{ Dir; State = ok|missing|unreadable; Error; Denied;
# Required; Left; Skipped; Files = @( @{ Name; Path; Status; Signer; Os; Error; Denied;
# Facts } ) } ). $Store: see Get-StoreAnswer; Error and Denied say why it is not 'ok'.
# Returns @{ Lines; Hit; Odd; Gap; Deferred }.
function Get-SigVerdict {
    param($Folders, $Store, [bool]$IsElevated)
    $out = New-Object System.Collections.ArrayList
    $unread = New-Object System.Collections.ArrayList
    $denied = New-Object System.Collections.ArrayList
    $listed = New-Object System.Collections.ArrayList
    $r = @{ Hit = $false; Odd = $false; Gap = $false; Deferred = $false }
    $read = 0; $answered = 0; $skipped = 0; $noStore = 0; $hits = 0; $more = New-Object System.Collections.ArrayList; $later = New-Object System.Collections.ArrayList; $odds = 0; $bare = 0
    $crowd = New-Object System.Collections.ArrayList; $moreHit = New-Object System.Collections.ArrayList; $moreOdd = New-Object System.Collections.ArrayList; $noRoot = New-Object System.Collections.ArrayList
    function Add-More { foreach ($m in $more) { [void]$out.Add($m) }; $more.Clear() }
    # Nearly all at once: the catalogs, not the programs.
    $total = 0; $many = 0
    foreach ($d in @($Folders)) {
        foreach ($f in @($d.Files)) {
            if ($null -eq $f -or $f.Link) { continue }
            if (Test-CatalogShape $f) { if ((Get-StoreAnswer $Store ([string]$f.Name)) -cne 'no') { $many++; $total++ } } elseif ((Get-SigGrade $f 'no') -ceq 'ok') { $total++ }
        }
    }
    $noCatalogs = ($many -ge $script:ManyAtLeast -and ($many * 4) -ge ($total * 3))
    foreach ($d in @($Folders)) {
        if ($null -eq $d) { continue }
        $dir = ConvertTo-PrintableText ([string]$d.Dir)
        if ([string]$d.State -ceq 'missing' -and $d.Required) { [void]$unread.Add(($dir + ' (not found, and every Windows has it)')); continue }
        if ([string]$d.State -ceq 'missing') { [void]$out.Add(('[INFO] ' + $dir + ' is not on this Windows, so it was not checked.')); continue }
        if ([string]$d.State -cne 'ok') {
            $t = $dir + ' (the folder could not be listed: ' + $(if ([string]$d.Error) { ConvertTo-PrintableText ([string]$d.Error) } else { 'no result' }) + ')'
            if ($d.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
            continue
        }
        $answered++; $skipped += [int]$d.Skipped
        if (@($d.Files).Count -eq 0 -and [int]$d.Left -eq 0) { [void]$unread.Add(($dir + ' (it listed no program, and Windows keeps hundreds there)')) }
        if ([int]$d.Left -gt 0) { [void]$unread.Add(($dir + ' (the time budget ran out with ' + [string]$d.Left + ' program(s) not looked at)')) }
        foreach ($f in @($d.Files)) {
            if ($null -eq $f) { continue }
            $p = ConvertTo-PrintableText ([string]$f.Path)
            $has = Get-StoreAnswer $Store ([string]$f.Name)
            if ($noCatalogs -and -not $f.Link -and $has -cne 'no' -and (Test-CatalogShape $f)) { [void]$crowd.Add($p); continue }
            $facts = $(if ([string]$f.Facts) { ' [' + (ConvertTo-PrintableText ([string]$f.Facts)) + ']' } else { '' })
            switch (Get-SigGrade $f $has) {
                'ok' { $read++ }
                'hit' {
                    $read++; $r.Hit = $true; $hits++
                    if ([string]$f.Status -ceq 'NotSigned') { $bare++ }
                    if ($hits -gt $script:MaxLines) { [void]$moreHit.Add($p) }
                    else { [void]$out.Add(('[CRITICAL] ' + $p + ' is not the file Windows put there: ' + $(if ($has -ceq 'yes' -or $has -ceq 'driver') { 'Windows has a program of this name, and ' } else { '' }) + (Get-SigWords $f) + ' (T1554).' + $facts)) }
                }
                'odd' {
                    $read++; $r.Odd = $true; $odds++
                    if ($odds -gt $script:MaxLines) { [void]$moreOdd.Add($p) }
                    $tail = $(switch ($has) {
                            'yes' { 'Windows has a program of this name, so this may not be the file Windows put there' }
                            'driver' { 'Windows brings a driver program of this name, so this may be a newer one from its maker or something else under its name' }
                            'maybe' { 'Windows keeps a program of this name, in another folder' }
                            { $script:Expected -ccontains (Get-FileKey ([string]$f.Name)) -and $has -ceq 'no' } { 'Microsoft puts a signed program of this name there, and this one is not it'; break }
                            'no' { 'Windows keeps no program of this name in its component store, so something installed later put it there' }
                            default { 'whether Windows has a program of this name could not be told' }
                        })
                    if ((Get-SignerKind ([string]$f.Signer)) -ceq 'windows') { $tail = 'a file that "Microsoft Windows" signed is marked as part of Windows, and this one is not' }
                    if ($odds -le $script:MaxLines) { [void]$out.Add(('[WARNING] ' + $p + ' is a program in a Windows system folder, and ' + (Get-SigWords $f) + '; ' + $tail + ' (T1554).' + $facts)) }
                }
                'listed' { $read++; [void]$listed.Add(($p + ' (' + $(if ([string]$f.Signer) { ConvertTo-PrintableText (([string]$f.Signer) -creplace '^CN=("[^"]*"|[^,]*).*\z', '$1') } else { 'no signer' }) + ')')) }
                'nostore' { if ($f.Link) { $skipped++; $t = $p + ' (a link, not opened: whether Windows has a program of that name is not known)'; if ($null -ne $Store -and $Store.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) } } else { $read++; $noStore++; [void]$listed.Add($p) } }
                'noroot' { $read++; [void]$noRoot.Add(($p + ' (signer ' + (ConvertTo-PrintableText ([string]$f.Signer)) + ')')) }
                'skip' { $skipped++ }
                default {
                    $t = $p + ' (' + $(if ([string]$f.Error) { ConvertTo-PrintableText ([string]$f.Error) } else { 'Windows could not judge its signature: ' + (ConvertTo-PrintableText ([string]$f.Status)) }) + ')'
                    if ($f.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
                }
            }
        }
    }
    if ($moreHit.Count) { [void]$out.Add(('[CRITICAL] Each of these ' + [string]$moreHit.Count + ' more is not the file Windows put there: ' + (Get-NameList $moreHit $more) + ' (T1554).')); Add-More }
    if ($moreOdd.Count) { [void]$out.Add(('[WARNING] Each of these ' + [string]$moreOdd.Count + ' more is a program in a Windows system folder, and its signature is not one that belongs there: ' + (Get-NameList $moreOdd $more) + ' (T1554).')); Add-More }
    if ($bare -ge 5) { [void]$out.Add(('[INFO] ' + [string]$bare + ' of these have no signature at all. Windows signs most of its programs through signature catalogs, so one damaged catalog makes every program it covers read this way too. That is a reason to repair Windows, not to pass them.')) }
    if ($r.Hit) { [void]$out.Add('[INFO] A program altered in place, another file under its name, and a damaged disk all read this way. Changing a file there needs administrator rights, so treat this PC as compromised until you know what did it. Keep a copy of the file first. Then run sfc /scannow as administrator, which can put Windows'' own file back; if it says it could not repair every file, run DISM /Online /Cleanup-Image /RestoreHealth and then sfc again. Audit again afterwards. (sfc does not cover MRT.exe: Windows Update brings that one.)') }
    if ($listed.Count) { [void]$out.Add(('[INFO] Validly signed, but not part of Windows (listed, not cleared; products and Microsoft''s own tools install programs here): ' + (Get-NameList $listed $more) + '.')); Add-More }
    if ($noCatalogs) { [void]$unread.Add(([string]$many + ' of ' + [string]$total + ' programs Windows has, which read as not signed by Windows (so many at once usually means that Windows'' signature catalogs did not answer: look at the Cryptographic Services service. If it is running, treat them as altered. An altered one among them cannot be told apart): ' + (Get-NameList $crowd $later 'Read as not signed by Windows'))) }
    if ($noStore) {
        $t = [string]$noStore + ' validly signed program(s) that are not part of Windows (its component store could not be listed in full, so whether Windows has a program of that name is not known: ' + $(if ($null -ne $Store -and [string]$Store.Error) { ConvertTo-PrintableText ([string]$Store.Error) } else { 'no result' }) + ')'
        if ($null -ne $Store -and $Store.Denied) { [void]$denied.Add($t) } else { [void]$unread.Add($t) }
    }
    if ($noRoot.Count) { [void]$unread.Add(([string]$noRoot.Count + ' program(s) signed with a Microsoft name (whether the certificate comes from Microsoft could not be told): ' + (Get-NameList $noRoot $later 'Signed with a Microsoft name that could not be followed'))) }
    # A refusal is the token's doing only on a standard-user token.
    if ($IsElevated) { foreach ($x in $denied) { [void]$unread.Add($x) } }
    elseif ($denied.Count) {
        $r.Deferred = $true
        [void]$out.Add(('[DEFERRED - ADMIN REQUIRED] ' + [string]$denied.Count + ' could not be read by a standard user: ' + (Get-NameList $denied $more) + '.'))
        Add-More
    }
    if ($answered -eq 0 -and $unread.Count -eq 0 -and -not $r.Deferred) { [void]$unread.Add('no system folder answered') }
    if ($unread.Count) {
        $r.Gap = $true
        [void]$out.Add(('[WARNING] System program signature check NOT performed ' + $(if ($read) { 'in full ' } else { '' }) + '-- ' + [string]$unread.Count + ' could not be judged: ' + (Get-NameList $unread $later 'Could not be judged') + ', so an altered program among them would go unseen (T1554).'))
        foreach ($m in $later) { [void]$out.Add($m) }
    }
    if (-not ($r.Hit -or $r.Odd -or $r.Gap -or $r.Deferred)) { [void]$out.Add(('[OK] No altered or unsigned program was found in the Windows system folders (' + [string]$read + ' programs read' + $(if ($skipped) { '; ' + [string]$skipped + ' not read here: links, other files that point elsewhere and names ending in a space or dot, see the check above; the sign-in screen''s programs, see Section 17' } else { '' }) + ').')) }
    else { [void]$out.Add(('[INFO] System program signatures: ' + [string]$read + ' programs read.')) }
    $r.Lines = @($out.ToArray())
    return $r
}

# PURE. The two shapes a missing catalog gives a genuine Windows program.
function Test-CatalogShape {
    param($F)
    if ([string]$F.Error) { return $false }
    if ([string]$F.Status -ceq 'NotSigned' -or (Get-SigState $F) -ceq 'strange') { return $true }
    # No missing catalog makes up a certificate.
    if ([string]$F.Root -ceq 'other') { return $false }
    return ([string]$F.Status -ceq 'Valid' -and $F.Os -ne $true -and (Get-SignerKind ([string]$F.Signer)) -ceq 'windows')
}

# Live. Does the folder, asked again, still list this name? Only a folder that
# answers without it makes a file gone; no answer means it is still there.
function Test-StillListed {
    param([string]$Dir, [string]$Name)
    try { return (@(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop | Where-Object { [string]::Equals([string]$_.Name, $Name, 'Ordinal') }).Count -gt 0) } catch { return $true }
}

# Live. When it was written, how big it is and its hash, to look it up.
function Get-FileFacts {
    param($Item)
    $t = ''
    try { $t = [string]::Format([Globalization.CultureInfo]::InvariantCulture, '{0} bytes; written {1:yyyy-MM-dd HH:mm} UTC, created {2:yyyy-MM-dd HH:mm} UTC', $Item.Length, $Item.LastWriteTimeUtc, $Item.CreationTimeUtc) } catch { $t = 'size and times not read' }
    $sha = $null; $fs = $null
    try {
        $sha = [Security.Cryptography.SHA256]::Create()
        $fs = New-Object IO.FileStream($Item.FullName, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete))
        $t += '; SHA256 ' + ([BitConverter]::ToString($sha.ComputeHash($fs)) -replace '-', '')
    } catch { $t += '; hash not read' } finally { if ($fs) { $fs.Dispose() }; if ($sha) { $sha.Dispose() } }
    return $t
}

# PURE. A component store folder of a driver is named after its .inf file:
# amd64_dual_kdnic.inf_31bf3856ad364e35_... (MEASURED).
function Test-DriverFolder { param([string]$Name) return ($Name -cmatch '\.inf_') }

# PURE. Must the file be opened to learn why it was not judged?
function Test-AskWhy { param($F) return (@('unread', 'strange') -ccontains (Get-SigState $F)) }

# Live. Every program name the component store holds: Names, and Drivers for one
# that only a driver's folder (named after its .inf file) holds. Only the
# store's own folders are listed; no file in them is opened.
function Read-StoreNames {
    param([string]$Path)
    $s = @{ State = 'ok'; Error = ''; Denied = $false; Names = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)); Drivers = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
    $subs = @()
    try { $subs = [IO.Directory]::GetDirectories($Path) }
    catch { $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }; $s.State = 'none'; $s.Error = $x.Message; $s.Denied = ($x -is [UnauthorizedAccessException]); return $s }
    if ($subs.Count -eq 0) { $s.State = 'none'; $s.Error = 'it lists no folder'; return $s }
    $other = $false
    foreach ($d in $subs) {
        $set = $(if (Test-DriverFolder ([IO.Path]::GetFileName($d))) { 'Drivers' } else { 'Names' })
        try {
            foreach ($p in [IO.Directory]::GetFiles($d)) { if ($p -cmatch '\.([eE][xX][eE]|[sS][cC][rR]|[cC][oO][mM])\z') { [void]$s[$set].Add((Get-FileKey ([IO.Path]::GetFileName($p)))) } }
        } catch {
            $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
            # Removed while the audit ran (servicing does that).
            if ($x -is [IO.DirectoryNotFoundException]) { continue }
            $s.State = 'part'; $s.Error = $x.Message
            if ($x -is [UnauthorizedAccessException]) { $s.Denied = $true } else { $other = $true }
        }
    }
    if ($other) { $s.Denied = $false }
    return $s
}

# PURE. A chain's error bits and the root it ends at -> 'ms' | 'other' |
# 'unread'. Not trusted (0x20) and a bad signature (0x8) are not Microsoft's.
# A part missing (0x10000) is no answer (MEASURED: a file signed through a
# catalog does not carry the certificates between), and neither is -1.
function Get-RootGrade {
    param([long]$Bits, [string]$Thumb)
    if ($Bits -lt 0) { return 'unread' }
    if (($Bits -band 0x28) -ne 0) { return 'other' }
    if (($Bits -band 0x10000) -ne 0) { return 'unread' }
    foreach ($t in $script:MsRootThumbs) { if ([string]::Equals($t, $Thumb, 'OrdinalIgnoreCase')) { return 'ms' } }
    return 'other'
}

# Live. Does the signer's certificate really come from Microsoft?
function Get-SignerRoot {
    param($Cert, [string]$Path)
    try {
        if (-not ('DzSigChain' -as [type])) { Add-Type -TypeDefinition $script:DzSigChainSource -ErrorAction Stop }
        $roots = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
        $st = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine')
        $st.Open('ReadOnly')
        try { foreach ($c in $st.Certificates) { if ($script:MsRootThumbs -contains $c.Thumbprint) { [void]$roots.Add($c) } } } finally { $st.Close() }
        if ($roots.Count -eq 0) { return 'unread' }
        # The certificates the file itself carries, when it carries any.
        $extra = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection
        try { $extra.Import($Path) } catch { $extra = New-Object Security.Cryptography.X509Certificates.X509Certificate2Collection }
        $end = ''; $thumb = ''; $info = [long]0
        $bits = [DzSigChain]::Build($Cert, $extra, $roots, '', 0, [ref]$end, [ref]$thumb, [ref]$info)
        return (Get-RootGrade $bits $thumb)
    } catch { return 'unread' }
}

# Live. One folder's programs. $SkipSignIn: Section 17 grades those.
function Read-SigFolder {
    param([string]$Dir, [bool]$SkipSignIn, $Watch)
    $d = @{ Dir = $Dir; State = 'ok'; Error = ''; Denied = $false; Left = 0; Skipped = 0; Files = @() }
    $items = @()
    try { $items = @(Get-ChildItem -LiteralPath $Dir -Force -ErrorAction Stop) }
    catch [System.Management.Automation.ItemNotFoundException] { $d.State = 'missing'; return $d }
    catch {
        $d.State = 'unreadable'; $d.Error = ($_.Exception.GetType().Name + ': ' + $_.Exception.Message)
        $d.Denied = ($_.Exception -is [UnauthorizedAccessException]); return $d
    }
    $files = New-Object System.Collections.ArrayList
    foreach ($it in $items) {
        if ($it.PSIsContainer) { continue }
        $n = [string]$it.Name
        if ($n -cnotmatch '\.([eE][xX][eE]|[sS][cC][rR]|[cC][oO][mM])[ .]*\z') { continue }
        # The swapped-program check judges a name ending in a space or a dot.
        if ($n -cmatch '[ .]\z' -or ($SkipSignIn -and $script:SignIn.Contains((Get-FileKey $n)))) { $d.Skipped++; continue }
        $f = @{ Name = $n; Path = ($Dir + '\' + $n); Status = ''; Signer = ''; Os = $null; Root = ''; Link = $false; Error = ''; Denied = $false; Facts = ''; Item = $it }
        # A link is not opened. Any other kind of reparse point is a gap in
        # the swapped-program check.
        if (($it.Attributes -band [IO.FileAttributes]::ReparsePoint) -ne 0) {
            if ([string]$it.LinkType -ceq 'SymbolicLink') { $f.Link = $true; [void]$files.Add($f) } else { $d.Skipped++ }
            continue
        }
        if ($Watch.Elapsed.TotalSeconds -gt $BudgetSeconds) { $d.Left++; continue }
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $f.Path -ErrorAction Stop
            $f.Status = [string]$s.Status; $f.Os = $s.IsOSBinary
            if ($s.SignerCertificate) { $f.Signer = [string]$s.SignerCertificate.Subject }
            if ($f.Status -ceq 'Valid' -and $f.Os -ne $true -and (Get-SignerKind $f.Signer) -cne 'other') { $f.Root = Get-SignerRoot $s.SignerCertificate $f.Path }
        } catch { $f.Error = $_.Exception.GetType().Name + ': ' + $_.Exception.Message }
        if (Test-AskWhy $f) {
            # Why: the signature call does not say that a file was refused.
            try { $fs = New-Object IO.FileStream($f.Path, [IO.FileMode]::Open, [IO.FileAccess]::Read, ([IO.FileShare]::ReadWrite -bor [IO.FileShare]::Delete)); $fs.Dispose() }
            catch {
                $x = $_.Exception; while ($x.InnerException) { $x = $x.InnerException }
                # Replaced while the audit ran: ordinary, and not a gap.
                if ($x -is [IO.FileNotFoundException] -and -not (Test-StillListed $Dir $n)) { continue }
                $f.Error = $x.Message; $f.Denied = ($x -is [UnauthorizedAccessException])
            }
        }
        [void]$files.Add($f)
    }
    $d.Files = @($files.ToArray())
    return $d
}

if ($SelfTest) {
    $fails = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Got)
        if ($Ok) { Write-Output "[OK]   $Name" } else { Write-Output "[FAIL] $Name$(if ($Got) { ": $Got" })"; $script:fails++ }
    }
    $msTail = ', O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    $msWin = 'CN=Microsoft Windows' + $msTail; $msCorp = 'CN=Microsoft Corporation' + $msTail
    $acme = 'CN=Acme Ltd, O=Acme Ltd, C=US'
    function P { param([string]$Name, [string]$Status = 'Valid', [string]$Signer = $msWin, $Os = $true, [string]$Err = '', [bool]$Denied = $false, [string]$Root = 'ms', [bool]$Link = $false)
        @{ Root = $Root; Link = $Link; Name = $Name; Path = ('C:\Windows\System32\' + $Name); Status = $Status; Signer = $Signer; Os = $Os; Error = $Err; Denied = $Denied; Facts = 'FACTS' } }
    function St { param([string]$State = 'ok', [bool]$Denied = $false)
        $q = @{ State = $State; Error = 'store error'; Denied = $Denied; Names = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
        if ($State -cne 'none') { foreach ($n in 'wermgr.exe', 'cmd.exe', 'calc.exe', 'setup.exe', 'explorer.exe') { [void]$q.Names.Add($n) }; $q.Drivers = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)); foreach ($n in 'igfxem.exe', 'wermgr.exe') { [void]$q.Drivers.Add($n) } }
        return $q }
    function V { param($Files, $Store = (St), [bool]$El = $true, [string]$State = 'ok', [string]$Err = '', [bool]$Denied = $false, [int]$Left = 0, [int]$Skipped = 0)
        $q = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = $State; Error = $Err; Denied = $Denied; Left = $Left; Skipped = $Skipped; Files = @($Files) }) $Store $El
        $q.Text = ($q.Lines -join "`n"); return $q }
    function Flags { param($q) return ((@('Hit', 'Odd', 'Gap', 'Deferred') | Where-Object { $q[$_] }) -join ',') }
    $good = P 'calc.exe'

    $v = V @($good, (P 'cmd.exe')) (St) $true 'ok' '' $false 0 8
    T 'an ordinary folder: [OK] counting what was read and what was not' ((Flags $v) -ceq '' -and $v.Text -cmatch '(?m)^\[OK\] No altered or unsigned program was found in the Windows system folders \(2 programs read; 8 not read here') $v.Text
    T 'a store that could not be listed raises nothing when every program is part of Windows' ((Flags (V @($good) (St 'none'))) -ceq '') ''

    # Every shape under a name Windows has (yes), has not (no), or that could
    # not be told (unknown). The grade of each is written out.
    # Columns: status, signer, part of Windows, root, then the grade when
    # Windows has the name: yes, maybe, no, unknown.
    $kits = 'CN=Microsoft Windows Kits Publisher' + $msTail; $hcp = 'CN=Microsoft Windows Hardware Compatibility Publisher' + $msTail; $p3 = 'CN=Microsoft 3rd Party Application Component' + $msTail
    $table = @(
        @('NotSigned', '', $false, '', 'hit', 'odd', 'odd', 'odd'), @('HashMismatch', $msWin, $false, '', 'hit', 'hit', 'hit', 'hit'), @('HashMismatch', $acme, $false, '', 'hit', 'odd', 'odd', 'odd'),
        @('HashMismatch', $msCorp, $false, '', 'hit', 'odd', 'odd', 'odd'), @('NotTrusted', $acme, $false, '', 'hit', 'odd', 'odd', 'odd'), @('UnknownError', $msWin, $false, '', 'hit', 'odd', 'odd', 'odd'),
        @('UnknownError', '', $false, '', 'odd', 'odd', 'odd', 'odd'), @('NotSupportedFileFormat', '', $false, '', 'odd', 'odd', 'odd', 'odd'), @('Incompatible', '', $false, '', 'odd', 'odd', 'odd', 'odd'), @('', '', $null, '', 'unread', 'unread', 'unread', 'unread'),
        @('Valid', '', $true, '', 'unread', 'unread', 'unread', 'unread'),
        @('Valid', $msWin, $true, '', 'ok', 'ok', 'ok', 'ok'), @('Valid', $msCorp, $true, '', 'ok', 'ok', 'ok', 'ok'),
        @('Valid', $msWin, $false, 'other', 'hit', 'odd', 'odd', 'odd'), @('Valid', $msWin, $false, 'ms', 'hit', 'odd', 'odd', 'odd'), @('Valid', $msWin, $null, 'unread', 'hit', 'odd', 'odd', 'odd'),
        @('Valid', $msCorp, $false, 'ms', 'odd', 'listed', 'listed', 'nostore'), @('Valid', $msCorp, $false, 'other', 'hit', 'odd', 'odd', 'odd'), @('Valid', $msCorp, $false, 'unread', 'odd', 'noroot', 'noroot', 'noroot'),
        @('Valid', $msCorp, $false, '', 'odd', 'noroot', 'noroot', 'noroot'), @('Valid', $kits, $false, 'ms', 'odd', 'listed', 'listed', 'nostore'),
        @('Valid', $hcp, $true, 'ms', 'hit', 'odd', 'listed', 'nostore'), @('Valid', $p3, $true, 'ms', 'hit', 'odd', 'listed', 'nostore'),
        @('Valid', $acme, $false, '', 'hit', 'odd', 'listed', 'nostore'), @('Valid', $acme, $true, '', 'hit', 'odd', 'listed', 'nostore'),
        @('Valid', 'CN=Microsoft Windows, O=Microsoft Corporation Ltd', $true, '', 'hit', 'odd', 'listed', 'nostore'),
        @('Valid', 'CN=Microsoft Windows, OU=O=Microsoft Corporation', $true, '', 'hit', 'odd', 'listed', 'nostore'),
        @('Valid', ('CN=Microsoft Windows Tools' + $msTail), $false, 'ms', 'odd', 'listed', 'listed', 'nostore'))
    foreach ($c in $table) {
        $i = 3
        foreach ($has in 'yes', 'maybe', 'no', 'unknown') {
            $i++; $g = Get-SigGrade (P 'x.exe' $c[0] $c[1] $c[2] '' $false $c[3]) $has
            T ('grade: [' + $c[0] + '] signer [' + $c[1] + '] part of Windows [' + $c[2] + '] root [' + $c[3] + '], Windows has the name: ' + $has + ' -> ' + $c[$i]) ([string]::Equals($g, $c[$i], 'Ordinal')) $g
        }
    }
    $i = 0; foreach ($has in 'yes', 'maybe', 'no', 'unknown') {
        $g = Get-SigGrade (P 'x.exe' '' '' $null '' $false '' $true) $has; $want = @('hit', 'odd', 'skip', 'nostore')[$i]; $i++
        T ('grade: a link, Windows has the name: ' + $has + ' -> ' + $want) ([string]::Equals($g, $want, 'Ordinal')) $g
    }
    $v = V @($good, (P 'MpSigStub.exe' 'NotSigned' '' $false))
    T 'an unsigned MpSigStub.exe: WARNING, and not "something installed later"' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'Microsoft puts a signed program of this name there' -and $v.Text -cnotmatch 'installed later') $v.Text
    T 'a Defender installer stub Microsoft signed is expected there, whatever the store holds' ((Get-SigGrade (P 'MpSigStub.exe' 'Valid' $msCorp $false) 'yes') -ceq 'listed') ''
    T 'the same name with a made-up Microsoft signer is not' ((Get-SigGrade (P 'MpSigStub.exe' 'Valid' $msCorp $false '' $false 'other') 'yes') -ceq 'hit') ''
    # Where a chain ends.
    foreach ($c in @(@(0, $script:MsRootThumbs[0], 'ms'), @(1, $script:MsRootThumbs[1], 'ms'), @(0, $script:MsRootThumbs[2].ToLowerInvariant(), 'ms'), @(0, 'AA', 'other'), @(0x20, $script:MsRootThumbs[0], 'other'), @(8, $script:MsRootThumbs[0], 'other'), @(0x10000, 'AA', 'unread'), @(0x10020, '', 'other'), @(-1, '', 'unread'))) {
        T ('chain bits ' + $c[0] + ' ending at [' + $c[1] + ']: ' + $c[2]) ((Get-RootGrade $c[0] $c[1]) -ceq $c[2]) ''
    }
    # Where Windows keeps a program: a fixed list, not today's links.
    $v = V @($good, (P 'explorer.exe' 'NotSigned' '' $false))
    T 'SysWOW64\explorer.exe replaced (Windows also keeps one in its own folder): CRITICAL' ((Flags $v) -ceq 'Hit') $v.Text
    foreach ($sg in $hcp, $acme) {
        $v = V @($good, (P 'igfxem.exe' 'Valid' $sg $false))
        T ('a driver program whose name Windows brings with a driver, signed by ' + $sg.Split(',')[0] + ': WARNING, not CRITICAL') ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'a newer one from its maker') $v.Text
    }
    $v = V @($good, (P 'igfxem.exe' 'NotSigned' '' $false))
    T 'the same name with no signature: CRITICAL' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'Windows has a program of this name') $v.Text
    T 'the same name, a link: CRITICAL' ((Flags (V @($good, (P 'igfxem.exe' '' '' $null '' $false '' $true)))) -ceq 'Hit') ''
    T 'a store folder named after an .inf file is a driver''s, another is not' ((Test-DriverFolder 'amd64_dual_kdnic.inf_31bf3856ad364e35_10.0.26100.1_none_0123456789abcdef') -and -not (Test-DriverFolder 'amd64_microsoft-windows-explorer_31bf3856ad364e35_10.0.26100.33822_none_9db585ce2171831b')) ''
    T 'a signature that makes no sense or did not come: the file is opened to learn why; a good one is not' ((Test-AskWhy (P 'x.exe' 'UnknownError' '' $false)) -and (Test-AskWhy (P 'x.exe' '' '' $null)) -and -not (Test-AskWhy (P 'x.exe'))) ''
    T 'a name both a driver and Windows itself hold is Windows'' own' ((Get-StoreAnswer (St) 'wermgr.exe') -ceq 'yes') ''
    T 'setup.exe, which the store holds and Windows keeps in other folders: maybe' ((Get-StoreAnswer (St) 'Setup.exe') -ceq 'maybe') ''

    T 'an error reading the signature is never a grade, whatever the status says' ((Get-SigGrade (P 'x.exe' 'Valid' $msWin $true 'IOException: in use') 'yes') -ceq 'unread') ''

    # What the report says.
    $v = V @($good, (P 'wermgr.exe' 'NotSigned' '' $false))
    T 'an unsigned file under the name wermgr.exe: CRITICAL with its facts, no [OK]' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch '(?m)^\[CRITICAL\] C:\\Windows\\System32\\wermgr\.exe is not the file Windows put there: .*it has no signature \(T1554\)\. \[FACTS\]' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    T 'the CRITICAL says to keep a copy before the repair, and what to do when sfc cannot' ($v.Text -cmatch 'Keep a copy of the file first\. Then run sfc /scannow .*RestoreHealth') $v.Text
    $v = V @($good, (P 'WerMgr.EXE' 'HashMismatch' $msWin $false))
    T 'one byte changed (the runner''s own answer), the name in another case: CRITICAL, "changed after it was signed"' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'it was changed after it was signed \(signer CN=Microsoft Windows,') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'UnknownError' $msWin $false))
    T 'signed by a made-up Microsoft Windows this PC does not trust: CRITICAL' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'a signature this PC does not trust \(UnknownError') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'Valid' $msWin $false '' $false 'other'))
    T 'signed by a made-up Microsoft Windows this PC was made to trust: CRITICAL, "not as part of Windows"' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'validly signed, but not as part of Windows .*that name is made up') $v.Text
    foreach ($who in $msWin, $msCorp) {
        $v = V @($good, (P 'newtool.exe' 'Valid' $who $false '' $false 'other'))
        T ('a made-up ' + $who.Split(',')[0] + ' under a name Windows does not have: WARNING, that name is made up') ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch '(?m)^\[WARNING\] .*newtool\.exe .*that name is made up') $v.Text
    }
    $v = V @($good, (P 'wermgr.exe' 'Valid' $msCorp $false '' $false 'other'))
    T 'a made-up Microsoft Corporation under a Windows name: CRITICAL, as any other company''s' ((Flags $v) -ceq 'Hit') $v.Text
    $v = V @($good, (P 'newtool.exe' 'Valid' $msCorp $false '' $false 'unread'))
    T 'a Microsoft name whose certificate could not be followed: a raised gap naming the file, never [OK]' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'could not be told\): .*newtool\.exe' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    $v = V @($good, (P 'MRT.exe' 'HashMismatch' $msWin $false))
    T 'MRT.exe altered (Windows has it, its store does not): CRITICAL' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch 'MRT\.exe is not the file Windows put there: Windows has a program of this name') $v.Text
    $v = V @($good, (P 'other.exe' 'HashMismatch' $msWin $false))
    T 'a file Microsoft Windows signed and something changed, under an unknown name: CRITICAL, not "installed later"' ((Flags $v) -ceq 'Hit' -and $v.Text -cnotmatch 'installed later') $v.Text
    $v = V @($good, (P 'wermgr.exe' '' '' $null '' $false '' $true))
    T 'wermgr.exe is a link (to Program Files, say): CRITICAL, and it says the link was not opened' ((Flags $v) -ceq 'Hit' -and $v.Text -cmatch '(?m)^\[CRITICAL\] .*wermgr\.exe .*it is a link to another place') $v.Text
    $v = V @($good, (P 'docker.exe' '' '' $null '' $false '' $true))
    T 'Docker''s own link (a name Windows does not have): left to the check above, and counted' ((Flags $v) -ceq '' -and $v.Text -cmatch '\(1 programs read; 1 not read here: links') $v.Text
    $v = V @($good, (P 'setup.exe' 'Valid' $acme $false))
    T 'a product''s setup.exe (Windows keeps its own in another folder): WARNING, not CRITICAL' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'in another folder') $v.Text
    $v = V @($good, (P 'docker.exe' 'NotSigned' '' $false))
    T 'Docker''s unsigned docker.exe (verbatim from the runner): WARNING, installed later' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch '(?m)^\[WARNING\] C:\\Windows\\System32\\docker\.exe is a program in a Windows system folder, and it has no signature; .*something installed later put it there \(T1554\)\. \[FACTS\]') $v.Text
    $v = V @($good, (P 'docker.exe' 'NotSigned' '' $false)) (St 'none')
    T 'the store not listed: an unsigned program is still the WARNING, and says what is not known' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'could not be told') $v.Text
    $v = V @($good, (P 'wermgr.exe' 'Valid' $msCorp $false))
    T 'a Windows name signed as Microsoft Corporation: WARNING, not CRITICAL' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch 'this may not be the file Windows put there') $v.Text
    $v = V @($good, (P 'vsjitdebugger.exe' 'Valid' $msCorp $false), (P 'acme.exe' 'Valid' $acme $false))
    T 'validly signed programs that are not part of Windows: listed with the signer, nothing raised' ((Flags $v) -ceq '' -and $v.Text -cmatch '(?m)^\[INFO\] Validly signed, but not part of Windows .*vsjitdebugger\.exe \(Microsoft Corporation\); .*acme\.exe \(Acme Ltd\)' -and $v.Text -cmatch '\[OK\] .*\(3 programs read') $v.Text

    # What could not be judged.
    $v = V @($good, (P 'odd.exe' 'UnknownError' '' $false))
    T 'a signature Windows cannot make sense of: a WARNING naming the file, never [OK]' ((Flags $v) -ceq 'Odd' -and $v.Text -cmatch '(?m)^\[WARNING\] .*odd\.exe is a program .*cannot make sense of its signature \(UnknownError\)' -and $v.Text -cnotmatch '\[OK\]') $v.Text
    $v = V @($good, (P 'locked.exe' '' '' $null 'Access denied' $true)) (St) $false
    T 'a file a standard user is refused: deferred, never a row' ((Flags $v) -ceq 'Deferred' -and $v.Text -cnotmatch '\[(OK|WARNING)\]') $v.Text
    T 'the same refusal elevated: a raised gap' ((Flags (V @($good, (P 'locked.exe' '' '' $null 'Access denied' $true)))) -ceq 'Gap') ''
    T 'a file in use on a standard-user token: still a raised gap' ((Flags (V @($good, (P 'busy.exe' '' '' $null 'in use')) (St) $false)) -ceq 'Gap') ''
    T 'a folder that could not be listed: a gap' ((Flags (V @() (St) $true 'unreadable' 'Access denied' $true)) -ceq 'Gap') ''
    T 'a folder that failed for another reason than a refusal, standard user: a raised gap' ((Flags (V @() (St) $false 'unreadable' 'a device error')) -ceq 'Gap') ''
    T 'a folder a standard user is refused: deferred' ((Flags (V @() (St) $false 'unreadable' 'Access denied' $true)) -ceq 'Deferred') ''
    T 'a folder that lists no program: a gap' ((Flags (V @())) -ceq 'Gap') ''
    $v = V @($good) (St) $true 'ok' '' $false 12
    T 'the time budget ran out: a gap saying how many were left' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch '12 program\(s\) not looked at') $v.Text
    $v = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'missing'; Required = $true }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'ok'; Files = @($good) }) (St) $true
    T 'System32 itself not found: a gap, whatever SysWOW64 answered' ((Flags $v) -ceq 'Gap') ($v.Lines -join ' | ')
    $v = Get-SigVerdict @(@{ Dir = 'C:\Windows\System32'; State = 'ok'; Files = @($good) }, @{ Dir = 'C:\Windows\SysWOW64'; State = 'missing' }) (St) $true
    T 'no SysWOW64 (32-bit Windows): said, not raised' ((Flags $v) -ceq '' -and ($v.Lines -join ' ') -cmatch 'SysWOW64 is not on this Windows') ($v.Lines -join ' | ')
    T 'no folder answered at all: a gap' ((Flags (Get-SigVerdict @(@{ Dir = 'x'; State = 'missing' }) (St) $true)) -ceq 'Gap') ''
    $acmeFile = P 'acme.exe' 'Valid' $acme $false
    $v = V @($good, $acmeFile) (St 'part')
    T 'the store listed in part and another company''s program: a raised gap that says why' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'store error') $v.Text
    T 'the same, the store refused a standard user: deferred' ((Flags (V @($good, $acmeFile) (St 'part' $true) $false)) -ceq 'Deferred') ''
    T 'the store failed for another reason than a refusal, standard user: a raised gap' ((Flags (V @($good, $acmeFile) (St 'part') $false)) -ceq 'Gap') ''
    T 'a name found in a store listed only in part is found' ((Flags (V @($good, (P 'wermgr.exe' 'NotSigned' '' $false)) (St 'part'))) -ceq 'Hit') ''
    T 'no store answer at all is unknown, never "no"' ((Get-StoreAnswer $null 'x.exe') -ceq 'unknown') ''
    $v = V @($good, (P 'wermgr.exe' 'NotSigned' '' $false), (P 'odd.exe' '' '' $null 'in use'), (P 'docker.exe' 'NotSigned' '' $false))
    T 'a finding, a warning and a gap: all three raised' ((Flags $v) -ceq 'Hit,Odd,Gap') (Flags $v)

    # Many at once. $crowd: programs Windows has.
    $big = St; foreach ($i in 1..600) { [void]$big.Names.Add('w' + $i + '.exe') }
    function W { param([int]$Bare, [int]$Fine, [int]$Junk = 0, $More = @(), [bool]$Admin = $true)
        $l = @(foreach ($i in 1..600) { if ($i -le $Bare) { P ('w' + $i + '.exe') 'NotSigned' '' $false } elseif ($i -le $Bare + $Fine) { P ('w' + $i + '.exe') } }) + @(for ($i = 0; $i -lt $Junk; $i++) { P ('j' + $i + '.exe') 'NotSigned' '' $false }) + @($More)
        return (V $l $big $Admin) }
    $v = W 60 20
    T '60 of 80 programs unsigned: one gap about the catalogs that names them, no finding for each' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch '60 of 80 programs Windows has, which read as not signed by Windows .*Cryptographic Services.*the 60 on the indented lines below' -and $v.Text -cmatch '(?m)^    .*w1\.exe; .*w20\.exe$' -and $v.Text -cmatch '(?m)^    .*w60\.exe$') $v.Text
    $v = W 60 20 0 @(P 'wermgr.exe' 'HashMismatch' $msWin $false)
    T 'an altered program among them is still CRITICAL: a changed file does not need the catalogs' ((Flags $v) -ceq 'Hit,Gap') (Flags $v)
    $v = W 60 20 1
    T 'an unsigned program Windows does not have is still its own WARNING' ((Flags $v) -ceq 'Odd,Gap' -and $v.Text -cmatch '(?m)^\[WARNING\] .*j0\.exe is a program') (Flags $v)
    $v = W 1 300 334
    T 'planted: 334 unsigned files beside one unsigned Windows program: that one is CRITICAL, no catalog excuse' ((Flags $v) -ceq 'Hit,Odd' -and $v.Text -cmatch '(?m)^\[CRITICAL\] .*w1\.exe is not the file' -and $v.Text -cnotmatch 'Cryptographic') (Flags $v)
    T 'planted: 40 lines for the unsigned files, one line for the other 294' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[WARNING\]' }).Count -eq 41 -and $v.Text -cmatch 'Each of these 294 more is a program in a Windows system folder, and ' -and $v.Text -cmatch '(?m)^    .*j333\.exe$') ''
    $v = W 100 300
    T '100 of 400 programs unsigned: CRITICAL, 40 lines and one that names the other 60, and what one damaged catalog does' ((Flags $v) -ceq 'Hit' -and @($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[CRITICAL\]' }).Count -eq 41 -and $v.Text -cmatch 'Each of these 60 more is not the file Windows put there: ' -and $v.Text -cmatch '(?m)^    .*w100\.exe$' -and $v.Text -cmatch '100 of these have no signature at all\. .*one damaged catalog') (Flags $v)
    T 'one unsigned Windows program: nothing about a damaged catalog' ((W 1 300).Text -cnotmatch 'damaged catalog') ''
    $v = W 60 0 0 @(P 'wermgr.exe' 'Valid' $msWin $false '' $false 'other')
    T 'a made-up Microsoft Windows among 60 unsigned programs is still CRITICAL: no missing catalog makes up a certificate' ((Flags $v) -ceq 'Hit,Gap') (Flags $v)
    $v = W 0 300 1100 @(P 'zz_implant.exe' 'NotSigned' '' $false)
    T 'planted: 1,100 unsigned files do not push the last name out, and no line runs on' ($v.Text -cmatch 'zz_implant\.exe' -and @($v.Text -split "`n" | Where-Object { $_.Length -gt 6000 }).Count -eq 0) ''
    T '39 unsigned of 39: each its own finding; 40 of 40: the catalogs' ((Flags (W 39 0)) -ceq 'Hit' -and (Flags (W 40 0)) -ceq 'Gap') ''
    T '59 of 79 (under three quarters): each its own finding' ((Flags (W 59 20)) -ceq 'Hit') ''
    $v = W 300 300
    T 'planted: half of the names Windows has are unsigned beside as many good ones: findings, no catalog excuse' ((Flags $v) -ceq 'Hit') (Flags $v)
    $v = W 60 0 0 @(P 'wermgr.exe' '' '' $null 'denied' $true) $false
    T 'a deferral beside a catalog gap: the 60 names stand under the gap, not under the deferral' ((Flags $v) -ceq 'Gap,Deferred' -and $v.Text -cmatch '(?m)^\[DEFERRED.*\n\[WARNING\].*\n    Read as not signed by Windows:\n    .*w1\.exe') $v.Text
    $fake = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'Valid' $msWin $false '' $false 'unread' }); $fine = @(foreach ($i in 61..80) { P ('w' + $i + '.exe') })
    T '60 Windows programs without the part-of-Windows mark, their certificates not followed: one gap' ((Flags (V ($fake + $fine) $big)) -ceq 'Gap') ''
    $tools = @(foreach ($i in 1..60) { P ('m' + $i + '.exe') 'Valid' $msCorp $false })
    $v = V ($tools + $good) $big
    T '60 of Microsoft''s own tools: every one listed, not a catalog fault' ((Flags $v) -ceq '' -and $v.Text -cmatch 'm60\.exe') ''
    $muddle = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'UnknownError' '' $false })
    T '60 Windows programs whose signatures make no sense: one gap about the catalogs' ((Flags (V ($muddle + $fine) $big)) -ceq 'Gap') ''
    $v = V @($good, (P 'docker.exe' '' '' $null '' $false '' $true)) (St 'part')
    T 'a link while the store could not be listed in full: a gap about a link, never "validly signed"' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'docker\.exe \(a link, not opened' -and $v.Text -cnotmatch '(?i)validly signed') $v.Text
    $v = V @($good, (P 'docker.exe' '' '' $null '' $false '' $true)) (St 'none' $true) $false
    T 'the same link when the store refused a standard user: a deferral' ((Flags $v) -ceq 'Deferred') $v.Text
    $v = W 1 20 100
    T 'planted: 100 unsigned files under names Windows does not have do not bring the catalog excuse about' ((Flags $v) -ceq 'Hit,Odd' -and $v.Text -cmatch 'w1\.exe is not the file Windows put there') (Flags $v)
    foreach ($f in (P 'docker.exe' '' '' $null '' $false '' $true), (P 'tool.exe' 'Valid' $acme $false)) {
        T ('a store that failed without refusing anyone is a gap on a standard-user token too: ' + $f.Name) ((Flags (V @($good, $f) (St 'part') $false)) -ceq 'Gap') ''
    }
    $theirs = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'Valid' $acme $false })
    T '60 Windows programs another company signed: CRITICAL, no catalog excuse' ((Flags (V ($theirs + $fine) $big)) -ceq 'Hit') ''
    $bad = @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'NotSigned' '' $false 'in use' })
    $v = V ($bad + $fine) $big
    T '60 programs that could not be read: named as that, not as a catalog fault' ((Flags $v) -ceq 'Gap' -and $v.Text -cmatch 'w1\.exe \(in use\)' -and $v.Text -cnotmatch 'Cryptographic') $v.Text
    T 'the catalogs and the store both silent: one gap, not hundreds of warnings' ((Flags (V @(foreach ($i in 1..60) { P ('w' + $i + '.exe') 'NotSigned' '' $false }) (St 'none'))) -ceq 'Gap') ''

    # Text from the machine.
    $v = V @((P ('a' + [char]10 + '[OK] x.exe') 'NotSigned' '' $false))
    T 'a line break in a name cannot forge a line' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[OK\]' }).Count -eq 0) $v.Text
    $v = V @((P 'x.exe' 'Valid' ('CN=Acme' + [char]10 + '[OK] fine, O=Acme') $false))
    T 'a line break in a signer cannot forge a line' (@($v.Text -split "`n" | Where-Object { $_ -cmatch '^\[OK\] fine' }).Count -eq 0) $v.Text
    T 'a letter outside plain ASCII in a name is not the plain letter' ((Get-StoreAnswer (St) ('wermgr' + [char]0x200B + '.exe')) -ceq 'no') ''
    $keep = [Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [Threading.Thread]::CurrentThread.CurrentCulture = [Globalization.CultureInfo]::GetCultureInfo('tr-TR')
        $q = St; [void]$q.Names.Add('msiexec.exe')
        T 'Turkish regional format: MSIEXEC.EXE is still a name Windows has' ((Get-StoreAnswer $q 'MSIEXEC.EXE') -ceq 'yes') ''
    } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $keep }
    if ($fails) { Write-Output "[FAIL] $fails system_sig_check self-test expectation(s) unmet"; exit 1 }
    Write-Output '[OK] system_sig_check self-test: a file under a Windows program''s name that is not signed as part of Windows is CRITICAL, an unsigned product is a WARNING, a signature that could not be judged is never [OK], and a catalog fault is one gap.'
    exit 0
}

# --- live ---------------------------------------------------------------------
$isAdmin = ($Elevated -eq 1)
if ($Elevated -lt 0) { try { $isAdmin = (New-Object Security.Principal.WindowsPrincipal([Security.Principal.WindowsIdentity]::GetCurrent())).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator) } catch { $isAdmin = $false } }
$realSystem = (-not $Dirs)
if ($realSystem) {
    # A 32-bit PowerShell on 64-bit Windows is shown SysWOW64 as System32.
    $first = 'System32'
    if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) { $first = 'Sysnative' }
    $Dirs = @(($env:SystemRoot + '\' + $first), ($env:SystemRoot + '\SysWOW64'))
}
$v = $null; $why = 'no result'
try {
    $watch = [Diagnostics.Stopwatch]::StartNew()
    $got = New-Object System.Collections.ArrayList
    for ($i = 0; $i -lt $Dirs.Count; $i++) { $one = Read-SigFolder ([string]$Dirs[$i]) ($realSystem -and $i -eq 0) $watch; $one.Required = ($i -eq 0); [void]$got.Add($one) }
    # The store is asked only when some program is not plainly Windows' own.
    $rest = @(foreach ($d in $got) { foreach ($f in @($d.Files)) { if ($null -ne $f -and (Get-SigGrade $f 'no') -cne 'ok') { $f } } })
    $store = $null
    if ($rest.Count) {
        $store = Read-StoreNames ($env:SystemRoot + '\WinSxS')
        # Dates and hash for what will be printed one by one.
        foreach ($g in 'hit', 'odd') {
            $n = 0
            foreach ($f in $rest) {
                if ($f.Link -or (Get-SigGrade $f (Get-StoreAnswer $store ([string]$f.Name))) -cne $g) { continue }
                $n++; if ($n -gt $script:MaxLines) { break }
                $f.Facts = Get-FileFacts $f.Item
            }
        }
    }
    $v = Get-SigVerdict @($got.ToArray()) $store $isAdmin
} catch { $v = $null; $why = ConvertTo-PrintableText $_.Exception.Message }
if ($null -eq $v -or @($v.Lines).Count -eq 0) {
    '[WARNING] System program signature check NOT performed -- the check failed before it produced a verdict (' + $why + ') (T1554).'
    $v = @{ Lines = @(); Hit = $false; Odd = $false; Gap = $true; Deferred = $false }
}
foreach ($l in $v.Lines) { $l }
try {
    if ($v.Hit) { Write-Marker -Name 'syssig_hit' -Sev 'CRITICAL' }
    if ($v.Odd) { Write-Marker -Name 'syssig_odd' -Sev 'WARNING' }
    if ($v.Gap) { Write-Marker -Name 'syssig_gap' -Sev 'WARNING' }
    if ($v.Deferred) { Write-Marker -Name 'syssig_deferred' -Sev '1' }
    Write-Marker -Name 'syssig_done' -Sev 'done'
} catch { ('system_sig_check: the verdict above could not be saved for the bat (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
