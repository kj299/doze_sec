# CI ONLY -- run by .github/workflows/runner-facts.yml, which runs ONLY when
# someone starts it by hand (workflow_dispatch), from the step named:
#   Print this runner's raw machine state (read-only)
# It lives in .github/ so it never reaches a USB stick.
#
# WHY: twice a Windows round went to a claim about the runner that nobody had
# measured (its stock Active Setup entries; the literal form of its autochk
# value), and a rule written from memory was wrong both times. Before a rule
# or a CI assertion leans on what a clean Windows machine holds, run this and
# read the answer. It costs one short Windows job, not the six-job suite.
#
# READ-ONLY but for EIGHT sections: two replace this runner's signature
# registrations for a moment, one at a time, and put each back; one makes a folder C:\dz_ci_acl_<pid>, reads
# who may write to it and removes it (the C:\SecurityAudit question), and four
# that copy programs into scratch folders of their own and remove them
# (two also trust a test certificate for a moment, and remove it). Else it
# changes nothing on the machine: it reads the registry, the
# task scheduler, the service manager, file signatures and two folders, and
# writes only runner_facts.txt in the workspace (uploaded as an artifact).
# Every section that cannot be read says so and the rest still print.
# A terminating error ends this body with exit 1. A statement-terminating
# error inside `try { } finally { $ErrorActionPreference = 'Continue' }`
# otherwise resumes AFTER the finally, and the body runs its own exit 0:
# #327's 18k step read success that way. lint.yml enforces this line.
trap { Write-Host ('FAILED: ' + $_ + ' ' + $_.InvocationInfo.PositionMessage); exit 1 }
if ($env:GITHUB_ACTIONS -cne 'true') { Write-Host 'CI runner only: cut short, this would leave Windows unable to judge signatures.'; exit 1 }
$ErrorActionPreference = 'Stop'
$script:out = New-Object System.Collections.Generic.List[string]

function Say { param([string]$Text) $script:out.Add($Text); Write-Host $Text }
function Section {
    param([string]$Title, [scriptblock]$Body)
    Say ''
    Say ('==== ' + $Title + ' ====')
    try { & $Body } catch { Say ('[COULD NOT READ] ' + (($_.Exception.Message) -replace '\s+', ' ')) }
}
function Show-Values {
    # Every value of a registry key, as name = data, without expanding
    # environment strings (the stored text is the fact).
    param([string]$Path)
    $k = Get-Item -LiteralPath $Path -EA Stop
    $names = @($k.GetValueNames())
    if ($names.Count -eq 0) { Say ('  (' + $Path + ': no values)'); return }
    foreach ($n in $names) {
        $d = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
        if ($d -is [array]) { $d = ($d | ForEach-Object { [string]$_ }) -join ' | ' }
        $shown = $n; if (-not $shown) { $shown = '(default)' }
        Say ('  ' + $Path + ' :: ' + $shown + ' [' + $k.GetValueKind($n) + '] = ' + [string]$d)
    }
}
function Show-KeyIfThere {
    param([string]$Path)
    try { Show-Values $Path }
    catch [System.Management.Automation.ItemNotFoundException] { Say ('  (' + $Path + ': key not present)') }
}

Section 'Which DLL and function judge signatures for Windows (every registration, both views)' {
    $dlls = @{}; $n = 0; $sw = [Diagnostics.Stopwatch]::StartNew()
    foreach ($view in 'Registry64', 'Registry32') {
        $tag = $(if ($view -eq 'Registry64') { '64' } else { '32' })
        $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', $view)
        foreach ($base in 'SOFTWARE\Microsoft\Cryptography\OID', 'SOFTWARE\Microsoft\Cryptography\Providers\Trust') {
            $todo = New-Object System.Collections.Stack; $todo.Push($base)
            while ($todo.Count) {
                $path = $todo.Pop(); $k = $hk.OpenSubKey($path)
                if (-not $k) { Say ('  ' + $tag + ' could not open ' + $path); continue }
                foreach ($c in $k.GetSubKeyNames()) { $todo.Push($path + '\' + $c) }
                $v = @(foreach ($m in $k.GetValueNames()) { $d = $k.GetValue($m, $null, 'DoNotExpandEnvironmentNames'); if ($d -is [byte[]]) { $d = '(' + $d.Length + ' bytes)' } elseif ($d -is [array]) { $d = $d -join ' & ' }; if ([string]$d -match '(?i)\.(dll|ocx|cpl|exe)') { $dlls[([Environment]::ExpandEnvironmentVariables([string]$d)).ToLowerInvariant()] = 1 }; $m + ' [' + $k.GetValueKind($m) + ']=' + [string]$d })
                # CryptDllFindOIDInfo only names things; its entries run nothing.
                if ($v.Count -and $path -notmatch '\\CryptDllFindOIDInfo\\') { $n++; Say ('  PROV|' + $tag + '|' + $path.Substring(31) + '|' + ($v -join ' ; ')) }
                $k.Close()
            }
        }
        $hk.Close()
    }
    Say ('  ' + $n + ' registrations in ' + $sw.ElapsedMilliseconds + ' ms')
    foreach ($d in @($dlls.Keys | Sort-Object)) {
        foreach ($f in $(if ($d -match '\\') { $d } else { "$env:SystemRoot\System32\$d"; "$env:SystemRoot\SysWOW64\$d" })) {
            if (-not (Test-Path -LiteralPath $f)) { Say ('  DLL ' + $f + ' :: not there'); continue }
            $g = Get-AuthenticodeSignature -LiteralPath $f
            Say ('  DLL ' + $f + ' :: ' + $g.Status + ' ; OS binary ' + $g.IsOSBinary + ' ; ' + $(if ($g.SignerCertificate) { $g.SignerCertificate.Subject -replace '^CN=([^,]*).*$', '$1' } else { '-' }))
        }
    }
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64')
    foreach ($p in 'SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}', 'SOFTWARE\Microsoft\Cryptography\Providers\Trust\FinalPolicy\{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}') {
        Say ('  access to ' + $p); $k = $hk.OpenSubKey($p); foreach ($r in $k.GetAccessControl().GetAccessRules($true, $true, [Security.Principal.NTAccount])) { Say ('    ' + $r.IdentityReference + ' ' + $r.RegistryRights + ' ' + $r.AccessControlType) }; $k.Close()
    }
    $hk.Close()
    foreach ($p in 'HKCU:\SOFTWARE\Microsoft\Windows\CurrentVersion\WinTrust\Trust Providers\Software Publishing', 'HKLM:\SOFTWARE\Microsoft\Cryptography\Wintrust\Config', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Wintrust\Config', 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\CurrentVersion\WinTrust\Trust Providers\Software Publishing') { Show-KeyIfThere $p }
}

Section 'Does Windows still refuse an altered file: clean, and with each signature judge replaced' {
    # CHANGES the signature registrations of this throwaway runner for a
    # moment, one at a time, and puts each back.
    $dir = Join-Path $env:RUNNER_TEMP ('dz_prov_' + $PID); New-Item -ItemType Directory -Path $dir -Force | Out-Null
    $child = Join-Path $dir 'child.ps1'
    [IO.File]::WriteAllText($child, @'
param([string]$Dir, [switch]$Find)
$ErrorActionPreference = 'Stop'
Add-Type -TypeDefinition @"
using System; using System.Runtime.InteropServices;
public static class DzWvt {
  [StructLayout(LayoutKind.Sequential)] struct Blob { public uint cb; public Guid subj; public IntPtr name; public uint n; public IntPtr p; public uint ns; public IntPtr ps; }
  [StructLayout(LayoutKind.Sequential)] struct Data { public uint cb; public IntPtr a; public IntPtr b; public uint ui; public uint rev; public uint choice; public IntPtr info; public uint action; public IntPtr state; public IntPtr url; public uint flags; public uint ctx; public IntPtr sig; }
  [DllImport("wintrust.dll", ExactSpelling = true)] static extern int WinVerifyTrust(IntPtr h, ref Guid action, ref Data d);
  public static int Ask(byte[] b, string sip) {
    GCHandle g = GCHandle.Alloc(b, GCHandleType.Pinned); IntPtr nm = Marshal.StringToHGlobalUni("dz_canary"); IntPtr bi = IntPtr.Zero;
    try {
      Blob x = new Blob(); x.cb = (uint)Marshal.SizeOf(typeof(Blob)); x.subj = new Guid(sip); x.name = nm; x.n = (uint)b.Length; x.p = g.AddrOfPinnedObject();
      bi = Marshal.AllocHGlobal(Marshal.SizeOf(typeof(Blob))); Marshal.StructureToPtr(x, bi, false);
      Data d = new Data(); d.cb = (uint)Marshal.SizeOf(typeof(Data)); d.ui = 2; d.choice = 3; d.info = bi; d.flags = 0x1010;
      Guid act = new Guid("00AAC56B-CD44-11d0-8CC2-00C04FC295EE");
      return WinVerifyTrust(new IntPtr(-1), ref act, ref d);
    } finally { if (bi != IntPtr.Zero) Marshal.FreeHGlobal(bi); Marshal.FreeHGlobal(nm); g.Free(); }
  }
}
"@
$pe = '{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'; $ps = '{603BCC1F-4B59-4E08-B724-D2C6297EF351}'
function SecOff([byte[]]$b) { if ($b.Length -lt 512 -or $b[0] -ne 77) { return 0 }; $e = [BitConverter]::ToInt32($b, 60); $o = $e + 24; $d = $(if ([BitConverter]::ToUInt16($b, $o) -eq 0x20b) { 144 } else { 128 }); return [BitConverter]::ToInt32($b, $o + $d) }
if ($Find) {
  $n = 0; $names = @()
  foreach ($f in (Get-ChildItem "$env:SystemRoot\System32\*" -Include *.exe, *.dll -File | Sort-Object Length)) { if ($f.Length -gt 400000) { break }; $b = [IO.File]::ReadAllBytes($f.FullName); if ((SecOff $b) -gt 0) { $n++; $names += ($f.Name + ' ' + $f.Length) } }
  "embedded signature, under 400 KB: $n : " + (($names | Select-Object -First 70) -join ', '); return
}
$t = [Diagnostics.Stopwatch]::StartNew()
foreach ($n in 'csrss.exe', 'wintrust.dll', 'smss.exe', 'services.exe', 'ci.dll', 'crypt32.dll', 'ntdll.dll') {
  $b = [IO.File]::ReadAllBytes("$env:SystemRoot\System32\$n"); $so = SecOff $b; if ($so -le 0) { "$n : no embedded signature"; continue }
  $r1 = [DzWvt]::Ask($b, $pe); $at = [int]($so / 2); $b[$at] = $b[$at] -bxor 1; $r2 = [DzWvt]::Ask($b, $pe)
  [IO.File]::WriteAllBytes("$Dir\alt.exe", $b)
  '{0} ({1} bytes) : memory genuine 0x{2:X8} altered 0x{3:X8} ; altered file {4}' -f $n, $b.Length, $r1, $r2, (Get-AuthenticodeSignature "$Dir\alt.exe").Status
}
$sp = Get-ChildItem "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules" -Recurse -Include *.ps1, *.psm1, *.psd1 -File | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'SIG # Begin' } | Sort-Object Length | Select-Object -First 3
foreach ($f in $sp) { $b = [IO.File]::ReadAllBytes($f.FullName); $r1 = [DzWvt]::Ask($b, $ps); $g1 = (Get-AuthenticodeSignature -SourcePathOrExtension '.ps1' -Content $b).Status; $b[40] = $b[40] -bxor 1; '{0} ({1} bytes) : memory genuine 0x{2:X8} {3} altered 0x{4:X8} {5}' -f $f.Name, $b.Length, $r1, $g1, [DzWvt]::Ask($b, $ps), (Get-AuthenticodeSignature -SourcePathOrExtension '.ps1' -Content $b).Status }
"ms: $($t.ElapsedMilliseconds)"
'@)
    function Kid([string]$What, [string[]]$More) { foreach ($l in @(& "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $child -Dir $dir @More 2>&1)) { Say ('  ' + $What + ' | ' + [string]$l) } }
    Kid 'find' @('-Find')
    Kid 'clean' @()
    $sip = 'SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDll'; $tr = 'SOFTWARE\Microsoft\Cryptography\Providers\Trust\'; $gen = '\{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'
    $plants = @(
        @('VerifyIndirectData PE -> ntdll!DbgUiContinue', ($sip + 'VerifyIndirectData\{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'), 'Dll', 'FuncName'),
        @('VerifyIndirectData PowerShell -> ntdll!DbgUiContinue', ($sip + 'VerifyIndirectData\{603BCC1F-4B59-4E08-B724-D2C6297EF351}'), 'Dll', 'FuncName'),
        @('FinalPolicy -> ntdll!DbgUiContinue', ($tr + 'FinalPolicy' + $gen), '$DLL', '$Function'),
        @('Signature -> ntdll!DbgUiContinue', ($tr + 'Signature' + $gen), '$DLL', '$Function'))
    foreach ($pl in $plants) {
        $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $k = $null
        try { $k = $hk.OpenSubKey($pl[1], $true) } catch { Say ('  ' + $pl[0] + ' :: an administrator may not write it: ' + $_.Exception.Message) }
        if (-not $k) { $hk.Close(); continue }
        $a = [string]$k.GetValue($pl[2]); $b = [string]$k.GetValue($pl[3])
        try { $k.SetValue($pl[2], "$env:SystemRoot\System32\ntdll.dll"); $k.SetValue($pl[3], 'DbgUiContinue'); Kid $pl[0] @() }
        finally { $k.SetValue($pl[2], $a); $k.SetValue($pl[3], $b); $k.Close(); $hk.Close() }
    }
    Kid 'clean again' @()
    # A registration removed rather than replaced.
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $par = $hk.OpenSubKey($tr + 'FinalPolicy', $true); $g = $gen.Substring(1)
    $k = $par.OpenSubKey($g); $a = [string]$k.GetValue('$DLL'); $b = [string]$k.GetValue('$Function'); $k.Close()
    try { $par.DeleteSubKeyTree($g); Kid 'FinalPolicy removed' @() } finally { $k = $par.CreateSubKey($g); $k.SetValue('$DLL', $a); $k.SetValue('$Function', $b); $k.Close(); $par.Close(); $hk.Close() }
    Remove-Item -LiteralPath $dir -Recurse -Force
}

Section 'How Windows reads the DLL value of a signature judge, and what answers for its own files' {
    Say ('  OS ' + [Environment]::OSVersion.Version + ' ; ' + (Get-CimInstance Win32_OperatingSystem).Caption + ' ; processor ' + $env:PROCESSOR_ARCHITECTURE)
    # Embedded, or through a catalog only?
    foreach ($n in 'wintrust', 'pwrshsip', 'msisip', 'appxsip', 'wshext', 'cryptnet', 'esdsip', 'cryptdlg') {
        $f = "$env:SystemRoot\System32\$n.dll"; if (-not (Test-Path -LiteralPath $f)) { Say ('  ' + $n + '.dll not there'); continue }
        $g = Get-AuthenticodeSignature -LiteralPath $f; $b = [IO.File]::ReadAllBytes($f); $e = [BitConverter]::ToInt32($b, 60) + 24
        $o = [BitConverter]::ToInt32($b, $e + $(if ([BitConverter]::ToUInt16($b, $e) -eq 0x20B) { 144 } else { 128 }))
        Say ('  ' + $n + '.dll ' + $g.Status + ' ; through ' + $g.SignatureType + ' ; carries a signature of its own: ' + ($o -gt 0))
    }
    $dir = Join-Path $env:RUNNER_TEMP ('dz_load_' + $PID); New-Item -ItemType Directory -Path $dir -Force | Out-Null
    foreach ($n in 'judge.dll', 'dot.dll', 'both.dll', 'both') { Copy-Item -LiteralPath "$env:SystemRoot\System32\psapi.dll" -Destination "$dir\$n" }
    Add-Type -Namespace Dz -Name Load -MemberDefinition '[DllImport("kernel32.dll", CharSet = CharSet.Unicode, SetLastError = true)] public static extern IntPtr LoadLibraryExW(string n, IntPtr f, uint g); [DllImport("kernel32.dll", CharSet = CharSet.Unicode)] public static extern uint GetModuleFileNameW(IntPtr h, System.Text.StringBuilder b, uint c); [DllImport("kernel32.dll")] public static extern bool FreeLibrary(IntPtr h);'
    foreach ($n in 'judge', 'judge.dll', 'dot.', 'dot.dll ', 'both') {
        $h = [Dz.Load]::LoadLibraryExW("$dir\$n", [IntPtr]::Zero, 0); $er = [Runtime.InteropServices.Marshal]::GetLastWin32Error()
        if ($h -eq [IntPtr]::Zero) { Say ('  LoadLibrary full path "' + $n + '" :: error ' + $er) }
        else { $sb = New-Object Text.StringBuilder 600; [void][Dz.Load]::GetModuleFileNameW($h, $sb, 600); Say ('  LoadLibrary full path "' + $n + '" :: loads ' + [IO.Path]::GetFileName($sb.ToString())); [void][Dz.Load]::FreeLibrary($h) }
    }
    Remove-Item -LiteralPath $dir -Recurse -Force
    # Whose %windir% and %SystemRoot% fill in the value: the program's own? The
    # judge of scripts is named through each for a moment.
    $kp = 'SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptSIPDllVerifyIndirectData\{603BCC1F-4B59-4E08-B724-D2C6297EF351}'
    $sc = @(Get-ChildItem "$env:SystemRoot\System32\WindowsPowerShell\v1.0\Modules" -Recurse -Include *.psd1, *.ps1 -File | Where-Object { [IO.File]::ReadAllText($_.FullName) -match 'SIG # Begin' } | Select-Object -First 1)
    if ($sc.Count) {
        $ask = "(Get-AuthenticodeSignature -SourcePathOrExtension .ps1 -Content ([IO.File]::ReadAllBytes('$($sc[0].FullName)'))).Status"
        $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $k = $hk.OpenSubKey($kp, $true); $a = $k.GetValue('Dll'); $kd = $k.GetValueKind('Dll')
        $tail = $a.Substring($env:SystemRoot.Length)
        try {
            foreach ($q in @(@('%windir%', 'String', ''), @('%windir%', 'ExpandString', ''), @('%windir%', 'ExpandString', "`$env:windir = 'C:\dz_none'; "), @('%SystemRoot%', 'ExpandString', ''), @('%SystemRoot%', 'ExpandString', "`$env:SystemRoot = 'C:\dz_none'; "))) {
                $k.SetValue('Dll', $q[0] + $tail, $q[1])
                $x = & "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe" -NoProfile -NonInteractive -Command ($q[2] + $ask) 2>&1
                Say ('  judge of scripts named ' + $q[0] + $tail + ' [' + $q[1] + '], ' + $(if ($q[2]) { 'the variable changed in the program' } else { 'nothing changed' }) + ' :: a signed script reads ' + [string]$x)
            }
        } finally { $k.SetValue('Dll', $a, $kd); $k.Close(); $hk.Close() }
    }
    # Entries that give an algorithm or a purpose a name, and their Flags.
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey('LocalMachine', 'Registry64'); $p = $hk.OpenSubKey('SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0\CryptDllFindOIDInfo'); $n = 0
    if ($p) { foreach ($c in $p.GetSubKeyNames()) { $n++; $k = $p.OpenSubKey($c); $fl = $k.GetValue('Flags'); if ($null -ne $k.GetValue('Algid') -or ($null -ne $fl -and $fl -ne 0)) { Say ('  OIDInfo ' + $c + ' :: ' + (@($k.GetValueNames() | ForEach-Object { $_ + '=' + [string]$k.GetValue($_) }) -join ' ; ')) }; $k.Close() }; $p.Close() }
    Say ('  OIDInfo entries: ' + $n); $hk.Close()
    # The check itself on this Windows, its self-test first.
    $ps = "$env:SystemRoot\System32\WindowsPowerShell\v1.0\powershell.exe"; $md = Join-Path $env:RUNNER_TEMP ('dz_prov_' + $PID); New-Item -ItemType Directory -Path $md -Force | Out-Null
    $x = @(& $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File tools\sig_provider_check.ps1 -SelfTest 2>&1 | ForEach-Object { [string]$_ })
    Say ('  sig_provider_check -SelfTest: exit ' + $LASTEXITCODE + ', ' + @($x | Where-Object { $_ -match '^\[OK\]   ' }).Count + ' case(s) passed'); foreach ($l in $x) { if ($l -match '^\[FAIL\]') { Say ('    ' + $l) } }
    foreach ($l in @(& $ps -NoProfile -NonInteractive -ExecutionPolicy Bypass -File tools\sig_provider_check.ps1 -MarkerDir $md 2>&1)) { Say ('  sig_provider_check says: ' + [string]$l) }
    Say ('  its markers: ' + (@(Get-ChildItem -LiteralPath $md | ForEach-Object { $_.Name }) -join ', ')); Remove-Item -LiteralPath $md -Recurse -Force
}

Section 'Whose root do the signers in System32 end at, and which names does Windows keep only outside it' {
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

# PURE. A chain's error bits and the root it ends at -> 'ms' | 'other' |
# 'unread'. Not trusted (0x20), a part missing (0x10000) and a bad signature
# (0x8) are not Microsoft's; -1 is no answer.
function Get-RootGrade {
    param([long]$Bits, [string]$Thumb)
    if ($Bits -lt 0) { return 'unread' }
    if (($Bits -band 0x10028) -ne 0) { return 'other' }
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


    $win = [Environment]::GetFolderPath('Windows'); $have = @{}
    $say1 = { param($p) $s = Get-AuthenticodeSignature -LiteralPath $p; if ($s.SignerCertificate) { $w = [Diagnostics.Stopwatch]::StartNew(); $g = Get-SignerRoot $s.SignerCertificate $p; Say ('  ' + $p + ' :: ' + $s.Status + ' ; OS binary ' + $s.IsOSBinary + ' ; ' + ($s.SignerCertificate.Subject -replace ', L=.*$', '') + ' ; root: ' + $g + ' in ' + $w.ElapsedMilliseconds + ' ms') } }
    foreach ($n in 'System32\appverif.exe', 'System32\microsoft.windows.softwarelogo.showdesktop.exe', 'System32\MpSigStub.exe', 'System32\vsjitdebugger.exe', 'SysWOW64\appverif.exe', 'SysWOW64\vsjitdebugger.exe', 'System32\cmd.exe', 'System32\MRT.exe', 'System32\sethc.exe', 'System32\utilman.exe', 'System32\osk.exe', 'System32\Magnify.exe', 'System32\Narrator.exe', 'System32\DisplaySwitch.exe', 'System32\AtBroker.exe', 'System32\EaseOfAccessDialog.exe', 'System32\concrt140.dll', 'System32\libomp140.x86_64.dll') { try { & $say1 (Join-Path $win $n) } catch { Say ('  ' + $n + ' :: ' + $_.Exception.Message) } }
    foreach ($p in 'C:\Program Files\Git\cmd\git.exe', 'C:\Program Files\PowerShell\7\pwsh.exe', 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe') { if (Test-Path -LiteralPath $p) { & $say1 $p } }
    foreach ($d in 'System32', 'SysWOW64') { foreach ($f in [IO.Directory]::GetFiles((Join-Path $win $d))) { $have[[IO.Path]::GetFileName($f).ToLowerInvariant()] = 1 } }
    $only = @{}
    foreach ($d in [IO.Directory]::GetDirectories((Join-Path $win 'WinSxS'))) { foreach ($f in [IO.Directory]::GetFiles($d)) { if ($f -match '\.(exe|com|scr)$') { $k = [IO.Path]::GetFileName($f).ToLowerInvariant(); if (-not $have.ContainsKey($k)) { $only[$k] = ([IO.Path]::GetFileName($d) -replace '_[0-9a-f]{16}_.*$', '') } } } }
    Say ('  names the store holds and the two folders do not: ' + $only.Count)
    $l = @($only.Keys | Sort-Object | ForEach-Object { $_ + '=' + $only[$_] }); for ($i = 0; $i -lt $l.Count; $i += 12) { Say ('  ' + (@($l[$i..([Math]::Min($i + 11, $l.Count - 1))]) -join ' ; ')) }
    $t = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_root_' + $PID); $null = New-Item -ItemType Directory -Path $t; $cert = $null
    try {
        # One byte changed: an unchanged copy still matches Windows' catalog,
        # which answers in place of the made-up signature (MEASURED).
        $f = Join-Path $t 'fake.exe'; $by = [IO.File]::ReadAllBytes((Join-Path $win 'System32\cmd.exe')); $by[0x50] = $by[0x50] -bxor 0xFF; [IO.File]::WriteAllBytes($f, $by)
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -CertStoreLocation Cert:\CurrentUser\My
        $null = Set-AuthenticodeSignature -LiteralPath $f -Certificate $cert
        & $say1 $f
        $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $root.Open('ReadWrite'); $root.Add($cert); $root.Close()
        & $say1 $f
    } catch { Say ('  not measured: ' + $_.Exception.Message) } finally {
        if ($cert) {
            try { $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $root.Open('ReadWrite'); $root.Remove($cert); Say ('  test certificate still trusted: ' + @($root.Certificates | Where-Object { $_.Thumbprint -eq $cert.Thumbprint }).Count); $root.Close() } catch { Say ('  the test certificate could not be removed: ' + $_.Exception.Message) }
            Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -Force -EA SilentlyContinue
        }
        Remove-Item -LiteralPath $t -Recurse -Force -EA SilentlyContinue
    }
}

Section 'What Windows says about a made-up Windows certificate, a broken signature and a moved program' {
    $win = [Environment]::GetFolderPath('Windows')
    $say2 = { param($what, $p) try { $s = Get-AuthenticodeSignature -LiteralPath $p -ErrorAction Stop; Say ('  ' + $what + ' :: ' + $s.Status + ' ; type ' + $s.SignatureType + ' ; OS binary ' + $s.IsOSBinary + ' ; signer ' + $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '-' }) + ' ; ' + ([string]$s.StatusMessage -replace '\s+', ' ')) } catch { Say ('  ' + $what + ' :: threw ' + $_.Exception.GetType().Name + ': ' + $_.Exception.Message) } }
    $t = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_eku_' + $PID); $null = New-Item -ItemType Directory -Path $t; $certs = @()
    try {
        $by = [IO.File]::ReadAllBytes((Join-Path $win 'System32\wermgr.exe')); $by[0x50] = $by[0x50] -bxor 0xFF
        $i = 0
        foreach ($eku in '1.3.6.1.5.5.7.3.3', '1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.10.3.6', '1.3.6.1.5.5.7.3.3,1.3.6.1.4.1.311.10.3.6,1.3.6.1.4.1.311.10.3.5,1.3.6.1.4.1.311.61.1.1') {
            $i++; $f = Join-Path $t ('eku' + $i + '.exe'); [IO.File]::WriteAllBytes($f, $by)
            $c = New-SelfSignedCertificate -Subject 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -KeyUsage DigitalSignature -KeySpec Signature -TextExtension @('2.5.29.37={text}' + $eku) -CertStoreLocation Cert:\CurrentUser\My
            $certs += $c
            $r = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $r.Open('ReadWrite'); $r.Add($c); $r.Close()
            $null = Set-AuthenticodeSignature -LiteralPath $f -Certificate $c
            & $say2 ('embedded, trusted, usages ' + $eku) $f
            # The same through a signature catalog that Windows is told to use.
            $g = Join-Path $t ('cat' + $i); $null = New-Item -ItemType Directory -Path $g; $bz = [byte[]]$by.Clone(); $bz[0x51] = [byte](0x10 + $i); [IO.File]::WriteAllBytes("$g\w.exe", $bz)
            $cat = Join-Path $t ('dz_rf_' + $PID + '_' + $i + '.cat')
            try {
                $null = New-FileCatalog -Path $g -CatalogFilePath $cat -CatalogVersion 2.0 -ErrorAction Stop
                $null = Set-AuthenticodeSignature -LiteralPath $cat -Certificate $c
                $root = Join-Path $win 'System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}'
                Copy-Item -LiteralPath $cat -Destination $root -ErrorAction Stop
                Start-Sleep -Seconds 5
                & $say2 ('through a catalog, trusted, usages ' + $eku) "$g\w.exe"
            } catch { Say ('  catalog case not measured: ' + $_.Exception.Message) } finally { Remove-Item -LiteralPath (Join-Path $win ('System32\CatRoot\{F750E6C3-38EE-11D1-85E5-00C04FC295EE}\' + (Split-Path -Leaf $cat))) -Force -EA SilentlyContinue }
        }
    } catch { Say ('  not measured: ' + $_.Exception.Message) } finally {
        $r = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $r.Open('ReadWrite')
        foreach ($c in $certs) { $r.Remove($c); Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $c.Thumbprint) -Force -EA SilentlyContinue }
        Say ('  made-up certificates still trusted: ' + @($r.Certificates | Where-Object { @($certs | ForEach-Object { $_.Thumbprint }) -contains $_.Thumbprint }).Count); $r.Close()
    }
    # A signature block that is damaged in three ways.
    try {
        $src = @((Join-Path $win 'System32\MpSigStub.exe'), 'C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe', 'C:\Program Files\Git\cmd\git.exe') | Where-Object { Test-Path -LiteralPath $_ } | Select-Object -First 1
        $b = [IO.File]::ReadAllBytes($src); $pe = [BitConverter]::ToInt32($b, 0x3C); $o = $pe + 24 + $(if ([BitConverter]::ToUInt16($b, $pe + 24) -eq 0x20B) { 144 } else { 128 })
        $va = [BitConverter]::ToInt32($b, $o); $sz = [BitConverter]::ToInt32($b, $o + 4); Say ('  signature block of ' + $src + ': ' + $sz + ' bytes at ' + $va + ' of ' + $b.Length)
        $x = [byte[]]$b.Clone(); for ($k = $va + 8; $k -lt $va + $sz; $k++) { $x[$k] = 0 }; [IO.File]::WriteAllBytes("$t\zero.exe", $x); & $say2 'signature bytes all zero' "$t\zero.exe"
        $x = [byte[]]$b.Clone(); for ($k = $va + 60; $k -lt $va + 160; $k++) { $x[$k] = 0x41 }; [IO.File]::WriteAllBytes("$t\part.exe", $x); & $say2 'signature bytes partly overwritten' "$t\part.exe"
        $x = [byte[]]$b.Clone(); $x[$va + 6] = 9; [IO.File]::WriteAllBytes("$t\type.exe", $x); & $say2 'signature of an unknown type' "$t\type.exe"
        $x = [byte[]]$b.Clone(); [BitConverter]::GetBytes([int]($b.Length + 4096)).CopyTo($x, $o); [IO.File]::WriteAllBytes("$t\past.exe", $x); & $say2 'signature block past the end of the file' "$t\past.exe"
        $x = [byte[]]$b.Clone(); [BitConverter]::GetBytes([int]0).CopyTo($x, $o); [BitConverter]::GetBytes([int]0).CopyTo($x, $o + 4); [IO.File]::WriteAllBytes("$t\none.exe", $x); & $say2 'no signature block' "$t\none.exe"
        $h = [IO.File]::Open("$t\none.exe", 'Open', 'ReadWrite', 'None'); try { & $say2 'held open by another handle' "$t\none.exe" } finally { $h.Dispose() }
    } catch { Say ('  damaged signatures not measured: ' + $_.Exception.Message) }
    Remove-Item -LiteralPath $t -Recurse -Force -EA SilentlyContinue
    # Names in both the Windows folder and a system folder, and generic ones.
    foreach ($n in 'explorer.exe', 'regedit.exe', 'hh.exe', 'notepad.exe', 'write.exe', 'setup.exe', '_isdel.exe', 'cl.exe', 'link.exe', 'jsc.exe', 'audit.exe', 'ssh.exe', 'sqlwriter.exe', 'sqldumper.exe', 'sqlservr.exe') {
        foreach ($d in [IO.Directory]::GetDirectories((Join-Path $win 'WinSxS'))) { if ([IO.File]::Exists("$d\$n")) { $l = @(& fsutil.exe hardlink list "$d\$n"); Say ('  ' + $n + ' in ' + (Split-Path -Leaf $d) + ' -> ' + (@($l | Where-Object { $_ -notmatch '\\WinSxS\\' }) -join ' , ')) } }
    }
    # The programs that judge signatures for Windows, as the registry names them.
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Cryptography\OID\EncodingType 0', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\OID\EncodingType 0') {
        foreach ($fn in 'CryptSIPDllVerifyIndirectData', 'CryptSIPDllGetSignedDataMsg') { foreach ($g in @(Get-ChildItem -LiteralPath "$k\$fn" -EA SilentlyContinue)) { Say ('  ' + $(if ($k -match 'WOW') { '32 ' } else { '64 ' }) + $fn + ' ' + $g.PSChildName + ' = ' + $g.GetValue('Dll') + ' ! ' + $g.GetValue('FuncName')) } }
    }
    foreach ($k in 'HKLM:\SOFTWARE\Microsoft\Cryptography\Providers\Trust', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Cryptography\Providers\Trust') {
        foreach ($g in @(Get-ChildItem -LiteralPath $k -EA SilentlyContinue)) { foreach ($q in @(Get-ChildItem -LiteralPath $g.PSPath -EA SilentlyContinue)) { Say ('  ' + $(if ($k -match 'WOW') { '32 ' } else { '64 ' }) + $g.PSChildName + ' ' + $q.PSChildName + ' = ' + $q.GetValue('$DLL') + ' ! ' + $q.GetValue('$Function')) } }
    }
}

Section 'System32 programs: the operating-system flag, Windows'' own copy of the name, and made-up signers' {
    $win = [Environment]::GetFolderPath('Windows')
    $show = { param($s) 'status ' + $s.Status + ' ; type ' + $s.SignatureType + ' ; OS binary ' + $s.IsOSBinary + ' ; signer ' + $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject } else { '-' }) + ' ; ' + ([string]$s.StatusMessage -replace '\s+', ' ') }
    $sw = [Diagnostics.Stopwatch]::StartNew(); $h = @{}; $all = @()
    foreach ($dir in 'System32', 'SysWOW64') {
        foreach ($f in @(Get-ChildItem -LiteralPath (Join-Path $win $dir) -Force | Where-Object { -not $_.PSIsContainer -and '.exe', '.com', '.scr' -contains $_.Extension -and ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 })) {
            $s = Get-AuthenticodeSignature -LiteralPath $f.FullName; $all += $f
            $k = [string]$s.Status + ' ; ' + $s.SignatureType + ' ; OS binary ' + $s.IsOSBinary + ' ; ' + $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1') } else { '-' })
            $h[$k] = 1 + [int]$h[$k]
            if (-not $s.IsOSBinary) { Say ('  not an OS binary: ' + $f.FullName + ' :: ' + (& $show $s)) }
        }
    }
    Say ('  read in ' + $sw.ElapsedMilliseconds + ' ms'); foreach ($k in @($h.Keys | Sort-Object)) { Say ('  ' + $h[$k] + ' x ' + $k) }
    # Does the component store hold a program of each name?
    $sw.Restart(); $dirs = [IO.Directory]::GetDirectories((Join-Path $win 'WinSxS')); Say ('  component store: ' + $dirs.Count + ' folders, listed in ' + $sw.ElapsedMilliseconds + ' ms')
    $sw.Restart(); $five = 'docker.exe', 'appverif.exe', 'vsjitdebugger.exe', 'wermgr.exe', 'cmd.exe'
    foreach ($n in $five) { $c = 0; foreach ($d in $dirs) { if ([IO.File]::Exists($d + '\' + $n)) { $c++ } }; Say ('  ' + $n + ': ' + $c + ' folder(s) hold it') }
    Say ('  five names asked in ' + $sw.ElapsedMilliseconds + ' ms')
    $sw.Restart(); $names = @{}; foreach ($d in $dirs) { foreach ($p in [IO.Directory]::GetFiles($d, '*.exe')) { $names[[IO.Path]::GetFileName($p).ToLowerInvariant()] = 1 } }
    Say ('  every .exe name in the store: ' + $names.Count + ' in ' + $sw.ElapsedMilliseconds + ' ms')
    Say ('  programs there whose name the store does not hold: ' + (@($all | Where-Object { $_.Extension -eq '.exe' -and -not $names.ContainsKey($_.Name.ToLowerInvariant()) } | ForEach-Object { $_.Directory.Name + '\' + $_.Name }) -join ', '))
    $t = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_os_' + $PID); $null = New-Item -ItemType Directory -Path $t; $cert = $null; $root = $null
    try {
        $src = [IO.File]::ReadAllBytes((Join-Path $win 'System32\wermgr.exe')); $x = [byte[]]$src.Clone(); $x[0x50] = $x[0x50] -bxor 0xFF
        [IO.File]::WriteAllBytes((Join-Path $t 'changed.exe'), $x)
        Say ('  one byte of the program changed: ' + (& $show (Get-AuthenticodeSignature -LiteralPath (Join-Path $t 'changed.exe'))))
        [IO.File]::WriteAllBytes((Join-Path $t 'fake.exe'), $x)
        $cert = New-SelfSignedCertificate -Type CodeSigningCert -Subject 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US' -CertStoreLocation Cert:\CurrentUser\My
        $null = Set-AuthenticodeSignature -LiteralPath (Join-Path $t 'fake.exe') -Certificate $cert
        Say ('  signed by a made-up Microsoft Windows, not trusted: ' + (& $show (Get-AuthenticodeSignature -LiteralPath (Join-Path $t 'fake.exe'))))
        $root = New-Object Security.Cryptography.X509Certificates.X509Store('Root', 'LocalMachine'); $root.Open('ReadWrite'); $root.Add($cert)
        Say ('  the same, once this PC trusts it: ' + (& $show (Get-AuthenticodeSignature -LiteralPath (Join-Path $t 'fake.exe'))))
        $y = [IO.File]::ReadAllBytes((Join-Path $t 'fake.exe')); $y[0x51] = $y[0x51] -bxor 0xFF; [IO.File]::WriteAllBytes((Join-Path $t 'broken.exe'), $y)
        Say ('  signed, then changed: ' + (& $show (Get-AuthenticodeSignature -LiteralPath (Join-Path $t 'broken.exe'))))
    } catch { Say ('  not measured: ' + $_.Exception.Message) } finally {
        if ($root) { try { if ($cert) { $root.Remove($cert) }; $root.Close() } catch { Say ('  the test certificate could not be removed: ' + $_.Exception.Message) } }
        if ($cert) { Remove-Item -LiteralPath ('Cert:\CurrentUser\My\' + $cert.Thumbprint) -Force -EA SilentlyContinue }
        Remove-Item -LiteralPath $t -Recurse -Force -EA SilentlyContinue
    }
}

Section 'Signatures in System32 and SysWOW64: how fast, and by which route (runs first, so nothing is in the cache)' {
    # Route A: hash each file once, ask the catalog database which catalog
    # lists the hash, and check each catalog's own signature once.
    # Route B: Get-AuthenticodeSignature, one per processor at a time.
    # Do the two agree, and what would the DLLs cost? Printed, never judged.
    Add-Type -TypeDefinition @'
using System; using System.IO; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class DzRfCat {
  [StructLayout(LayoutKind.Sequential, CharSet=CharSet.Unicode)] struct INFO { public int cb; [MarshalAs(UnmanagedType.ByValTStr, SizeConst=260)] public string file; }
  [DllImport("wintrust.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CryptCATAdminAcquireContext2(out IntPtr h, ref Guid sub, string alg, IntPtr policy, int flags);
  [DllImport("wintrust.dll", SetLastError=true)] static extern bool CryptCATAdminCalcHashFromFileHandle2(IntPtr h, SafeFileHandle f, ref int cb, [Out] byte[] b, int flags);
  [DllImport("wintrust.dll", SetLastError=true)] static extern IntPtr CryptCATAdminEnumCatalogFromHash(IntPtr h, byte[] b, int cb, int flags, IntPtr prev);
  [DllImport("wintrust.dll", CharSet=CharSet.Unicode, SetLastError=true)] static extern bool CryptCATCatalogInfoFromContext(IntPtr c, ref INFO i, int flags);
  [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseCatalogContext(IntPtr h, IntPtr c, int flags);
  [DllImport("wintrust.dll")] static extern bool CryptCATAdminReleaseContext(IntPtr h, int flags);
  static IntPtr ctx = IntPtr.Zero;
  public static string Open(string alg) { Guid g = new Guid("F750E6C3-38EE-11D1-85E5-00C04FC295EE"); return CryptCATAdminAcquireContext2(out ctx, ref g, alg, IntPtr.Zero, 0) ? "ok" : "error " + Marshal.GetLastWin32Error(); }
  public static void Close() { if (ctx != IntPtr.Zero) CryptCATAdminReleaseContext(ctx, 0); ctx = IntPtr.Zero; }
  // "cat|<n>|<first catalog>" or "none|<error>" or "error|<step>|<code>"
  public static string Look(string p) {
    byte[] b = new byte[64]; int cb = b.Length;
    try {
      using (var f = new FileStream(p, FileMode.Open, FileAccess.Read, FileShare.ReadWrite | FileShare.Delete)) {
        if (!CryptCATAdminCalcHashFromFileHandle2(ctx, f.SafeFileHandle, ref cb, b, 0)) return "error|hash|" + Marshal.GetLastWin32Error();
      }
    } catch (Exception e) { return "error|open|" + e.GetType().Name; }
    IntPtr c = CryptCATAdminEnumCatalogFromHash(ctx, b, cb, 0, IntPtr.Zero);
    if (c == IntPtr.Zero) return "none|" + Marshal.GetLastWin32Error();
    INFO i = new INFO(); i.cb = Marshal.SizeOf(typeof(INFO));
    string r = CryptCATCatalogInfoFromContext(c, ref i, 0) ? "cat|" + i.file : "error|info|" + Marshal.GetLastWin32Error();
    CryptCATAdminReleaseCatalogContext(ctx, c, 0);
    return r;
  }
}
'@
    $win = [Environment]::GetFolderPath('Windows')
    $nameOf = { param($s) [string]$s.Status + ' ' + $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1') } else { '-' }) }
    $tally = { param($h) (@($h.Keys | Sort-Object) | ForEach-Object { $_ + ' x' + $h[$_] }) -join ' ; ' }
    # Signatures, several at a time; returns path -> "status signer".
    $pool = {
        param([string[]]$Paths, [int]$N)
        $rp = [runspacefactory]::CreateRunspacePool(1, $N); $rp.Open(); $jobs = @(); $res = @{}
        $size = [int][Math]::Ceiling($Paths.Count / [double]($N * 4)); if ($size -lt 1) { $size = 1 }
        for ($i = 0; $i -lt $Paths.Count; $i += $size) {
            $ps = [powershell]::Create(); $ps.RunspacePool = $rp
            [void]$ps.AddScript('param($l) foreach ($p in $l) { $s = Get-AuthenticodeSignature -LiteralPath $p; $p + "|" + $s.Status + " " + $(if ($s.SignerCertificate) { $s.SignerCertificate.Subject -replace ''^CN=("[^"]*"|[^,]*).*$'', ''$1'' } else { "-" }) }').AddArgument(@($Paths[$i..([Math]::Min($i + $size, $Paths.Count) - 1)]))
            $jobs += @{ P = $ps; H = $ps.BeginInvoke() }
        }
        foreach ($j in $jobs) { foreach ($l in $j.P.EndInvoke($j.H)) { $k = ([string]$l).IndexOf('|'); $res[([string]$l).Substring(0, $k)] = ([string]$l).Substring($k + 1) }; $j.P.Dispose() }
        $rp.Dispose(); return $res
    }
    Say ('  processors: ' + [Environment]::ProcessorCount + ' ; process is 64-bit: ' + [Environment]::Is64BitProcess)
    $cpu = { [Diagnostics.Process]::GetCurrentProcess().TotalProcessorTime.TotalMilliseconds }
    $sw = [Diagnostics.Stopwatch]::StartNew()
    Say ('  catalog database, SHA256: ' + [DzRfCat]::Open('SHA256') + ' in ' + $sw.ElapsedMilliseconds + ' ms')
    $catSig = @{}; $catMs = 0; $tc = New-Object Diagnostics.Stopwatch
    try {
        foreach ($kind in 'programs', 'DLLs') {
            foreach ($dir in 'System32', 'SysWOW64') {
                $ext = $(if ($kind -ceq 'programs') { '.exe', '.com', '.scr' } else { , '.dll' })
                $files = @(Get-ChildItem -LiteralPath (Join-Path $win $dir) -Force | Where-Object { -not $_.PSIsContainer -and $ext -contains $_.Extension -and ($_.Attributes -band [IO.FileAttributes]::ReparsePoint) -eq 0 })
                $mb = [Math]::Round((($files | Measure-Object -Property Length -Sum).Sum) / 1MB)
                $how = @{}; $verd = @{}; $rest = @(); $c0 = & $cpu; $sw.Restart(); $tc.Reset()
                foreach ($f in $files) {
                    $r = [DzRfCat]::Look($f.FullName)
                    if ($r.StartsWith('cat|')) {
                        $c = $r.Substring(4)
                        if (-not $catSig.ContainsKey($c)) { $tc.Start(); $catSig[$c] = (& $nameOf (Get-AuthenticodeSignature -LiteralPath $c)); $tc.Stop() }
                        $verd[$f.FullName] = $catSig[$c]; $how['in a catalog: ' + $catSig[$c]] = 1 + [int]$how['in a catalog: ' + $catSig[$c]]
                    } else { $rest += $f.FullName; $how[$r] = 1 + [int]$how[$r] }
                }
                Say ('  -- A ' + $dir + ' ' + $kind + ': ' + $files.Count + ' files, ' + $mb + ' MB, in ' + $sw.ElapsedMilliseconds + ' ms (' + $tc.ElapsedMilliseconds + ' ms of it checking catalogs; processor ' + [int]((& $cpu) - $c0) + ' ms) ; catalogs seen so far ' + $catSig.Count + ' ; ' + (& $tally $how) + ' --')
                $sw.Restart(); $rh = @{}
                foreach ($p in $rest) { $v = & $nameOf (Get-AuthenticodeSignature -LiteralPath $p); $verd[$p] = $v; $rh[$v] = 1 + [int]$rh[$v]; if ($v -notmatch '^Valid Microsoft (Windows|Corporation)$') { Say ('     ' + $p + ' :: ' + $v) } }
                Say ('     the ' + $rest.Count + ' in no catalog, by Get-AuthenticodeSignature: ' + $sw.ElapsedMilliseconds + ' ms ; ' + (& $tally $rh))
                if ($kind -ceq 'programs') {
                    $c0 = & $cpu; $sw.Restart(); $b = & $pool @($files | ForEach-Object { $_.FullName }) ([Environment]::ProcessorCount)
                    $ms = $sw.ElapsedMilliseconds; $diff = @($files | Where-Object { $b[$_.FullName] -cne $verd[$_.FullName] })
                    Say ('  -- B ' + $dir + ' ' + $kind + ': ' + $b.Count + ' answers, ' + [Environment]::ProcessorCount + ' at a time, in ' + $ms + ' ms (processor ' + [int]((& $cpu) - $c0) + ' ms) ; differ from A: ' + $diff.Count + ' --')
                    foreach ($x in @($diff | Select-Object -First 15)) { Say ('     ' + $x.Name + ' :: A ' + $verd[$x.FullName] + ' :: B ' + $b[$x.FullName]) }
                }
            }
        }
        # A sample of DLLs through both routes: agreement, not speed.
        $some = @(Get-ChildItem -LiteralPath (Join-Path $win 'System32') -Filter '*.dll' -Force | Where-Object { -not $_.PSIsContainer } | Sort-Object Name); $pick = @(for ($i = 0; $i -lt $some.Count; $i += 12) { $some[$i].FullName })
        $sw.Restart(); $b = & $pool $pick ([Environment]::ProcessorCount); $d = 0
        foreach ($p in $pick) { $r = [DzRfCat]::Look($p); $a = $(if ($r.StartsWith('cat|')) { $c = $r.Substring(4); if (-not $catSig.ContainsKey($c)) { $catSig[$c] = (& $nameOf (Get-AuthenticodeSignature -LiteralPath $c)) }; $catSig[$c] } else { $b[$p] }); if ($a -cne $b[$p]) { $d++; if ($d -le 10) { Say ('     ' + $p + ' :: A ' + $a + ' :: B ' + $b[$p]) } } }
        Say ('  -- every 12th System32 DLL, both routes: ' + $pick.Count + ' files, ' + $d + ' differ --')
        # What each route says about a changed and an unsigned program.
        $t = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_sig_' + $PID); $null = New-Item -ItemType Directory -Path $t
        try {
            $src = [IO.File]::ReadAllBytes((Join-Path $win 'System32\wermgr.exe'))
            [IO.File]::WriteAllBytes((Join-Path $t 'same.exe'), $src)
            $x = [byte[]]$src.Clone(); $x[$x.Length - 600] = $x[$x.Length - 600] -bxor 1; [IO.File]::WriteAllBytes((Join-Path $t 'changed.exe'), $x)
            [IO.File]::WriteAllBytes((Join-Path $t 'appended.exe'), [byte[]]($src + (New-Object byte[] 64)))
            [IO.File]::WriteAllText((Join-Path $t 'text.exe'), 'not a program')
            [IO.File]::WriteAllText((Join-Path $t 'empty.exe'), '')
            foreach ($f in @(Get-ChildItem -LiteralPath $t)) { $s = $null; $e = ''; try { $s = & $nameOf (Get-AuthenticodeSignature -LiteralPath $f.FullName -EA Stop) } catch { $e = $_.Exception.Message }; Say ('  ' + $f.Name + ' :: A ' + [DzRfCat]::Look($f.FullName) + ' :: B ' + $s + $e) }
        } finally { Remove-Item -LiteralPath $t -Recurse -Force -EA SilentlyContinue }
    } finally { [DzRfCat]::Close() }
    foreach ($c in @($catSig.Keys | Where-Object { $catSig[$_] -cne 'Valid Microsoft Windows' })) { Say ('  catalog not signed by Microsoft Windows: ' + $c + ' :: ' + $catSig[$c]) }
}

Section 'Machine' {
    $os = Get-CimInstance -ClassName Win32_OperatingSystem
    Say ('  ' + $os.Caption + ' | version ' + $os.Version + ' | build ' + $os.BuildNumber + ' | ' + $os.OSArchitecture)
    $cv = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion'
    Say ('  EditionID ' + $cv.EditionID + ' | DisplayVersion ' + $cv.DisplayVersion + ' | UBR ' + $cv.UBR + ' | InstallationType ' + $cv.InstallationType)
    Say ('  PowerShell ' + $PSVersionTable.PSVersion + ' (' + $PSVersionTable.PSEdition + ') | culture ' + [Globalization.CultureInfo]::CurrentCulture.Name + ' | UI ' + [Globalization.CultureInfo]::CurrentUICulture.Name)
    $id = [Security.Principal.WindowsIdentity]::GetCurrent()
    $admin = (New-Object Security.Principal.WindowsPrincipal($id)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator)
    Say ('  account ' + $id.Name + ' | administrator token: ' + $admin)
}

Section 'Run and RunOnce keys' {
    foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') { Show-KeyIfThere $p }
}

Section 'Startup folders (a shortcut shows its target and arguments)' {
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup')) {
        $items = @(Get-ChildItem -LiteralPath $dir -Force -EA Stop)
        if ($items.Count -eq 0) { Say ('  (' + $dir + ': empty)'); continue }
        foreach ($i in $items) {
            $line = '  ' + $i.FullName
            if ($i.Extension -ieq '.lnk') { $l = $shell.CreateShortcut($i.FullName); $line += ' -> ' + $l.TargetPath + ' ' + $l.Arguments }
            Say $line
        }
    }
}

Section 'Winlogon, Session Manager BootExecute, and Lsa values' {
    Show-KeyIfThere 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Winlogon'
    $sm = Get-Item -LiteralPath 'HKLM:\SYSTEM\CurrentControlSet\Control\Session Manager'
    foreach ($n in 'BootExecute', 'SetupExecute', 'Execute', 'S0InitialCommand') {
        if (@($sm.GetValueNames()) -contains $n) { Say ('  Session Manager :: ' + $n + ' = ' + ((@($sm.GetValue($n)) | ForEach-Object { '[' + [string]$_ + ']' }) -join ' ')) }
        else { Say ('  Session Manager :: ' + $n + ' (not present)') }
    }
    Show-KeyIfThere 'HKLM:\SYSTEM\CurrentControlSet\Control\Lsa'
}

Section 'Active Setup installed components (StubPath)' {
    foreach ($root in 'HKLM:\SOFTWARE\Microsoft\Active Setup\Installed Components', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Active Setup\Installed Components') {
        foreach ($c in @(Get-ChildItem -LiteralPath $root -EA Stop)) {
            $v = $c.GetValue('StubPath', $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames)
            if ($null -ne $v) { Say ('  ' + $c.PSChildName + ' :: IsInstalled=' + [string]$c.GetValue('IsInstalled') + ' :: StubPath=' + [string]$v) }
        }
    }
}

Section 'Scheduled tasks and what each one runs' {
    foreach ($t in @(Get-ScheduledTask | Sort-Object TaskPath, TaskName)) {
        $acts = @()
        foreach ($a in @($t.Actions)) {
            if ($a.CimClass.CimClassName -eq 'MSFT_TaskExecAction') { $acts += ('exec: ' + $a.Execute + ' ' + $a.Arguments) }
            elseif ($a.CimClass.CimClassName -eq 'MSFT_TaskComHandlerAction') { $acts += ('com: ' + $a.ClassId) }
            else { $acts += ($a.CimClass.CimClassName) }
        }
        Say ('  ' + $t.TaskPath + $t.TaskName + ' [' + $t.State + '; ' + $t.Principal.UserId + '] ' + ($acts -join ' ; '))
    }
}

Section 'Services (start mode, state, account, command line)' {
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service | Sort-Object Name)) {
        Say ('  ' + $s.Name + ' [' + $s.StartMode + '/' + $s.State + '; ' + $s.StartName + '] ' + $s.PathName)
    }
}

Section 'PATH folders (machine, then user), and whether each exists' {
    foreach ($scope in 'Machine', 'User') {
        foreach ($d in @(([Environment]::GetEnvironmentVariable('Path', $scope) -split ';') | Where-Object { $_ })) {
            $x = [Environment]::ExpandEnvironmentVariables($d)
            Say ('  ' + $scope + ' :: ' + $d + ' :: exists=' + (Test-Path -LiteralPath $x -PathType Container))
        }
    }
}

Section 'Defender exclusion store: can an administrator read it directly?' {
    # tests\cleanup_selftest.ps1 reads this store when Defender is stopped.
    # Printed: whether it opens, and how many path exclusions it holds -- not
    # the paths.
    foreach ($kind in 'Paths', 'Processes', 'Extensions') {
        $p = 'HKLM:\SOFTWARE\Microsoft\Windows Defender\Exclusions\' + $kind
        try { $k = Get-Item -LiteralPath $p -EA Stop; Say ('  ' + $p + ' :: readable, ' + @($k.GetValueNames()).Count + ' value(s)') }
        catch [System.Management.Automation.ItemNotFoundException] { Say ('  ' + $p + ' :: absent (no such key)') }
        catch { Say ('  ' + $p + ' :: NOT readable: ' + (($_.Exception.Message) -replace '\s+', ' ')) }
    }
    Say ('  WinDefend service: ' + [string](Get-Service -Name WinDefend -EA Stop).Status)
}

Section 'Programs the stored command lines name (Run, RunOnce, Startup, task actions, services)' {
    # The benign set Step 4 needs: for every stored command line, the program
    # Windows would start, found the way CreateProcess finds it (a quoted
    # path, else each prefix that ends at a space, as written and with .exe;
    # a bare name in System32 or the Windows folder), and who signed it.
    # Printed, never judged. Only a path on a local fixed drive is opened:
    # a \\server path, a removable drive or anything else is named UNOPENED.
    $sysDir = [Environment]::GetFolderPath('System')
    $winDir = $env:SystemRoot
    $sigCache = @{}
    function Test-LocalFile {
        param([string]$P)
        if ($P -notmatch '^[A-Za-z]:\\') { return $false }
        try { if ((New-Object IO.DriveInfo($P.Substring(0, 1))).DriveType -ne [IO.DriveType]::Fixed) { return $false } } catch { return $false }
        return (Test-Path -LiteralPath $P -PathType Leaf)
    }
    function Find-NamedProgram {
        # @{ Path; Rest; How } -- How is quoted, prefix, bare, unresolved or unopened.
        param([string]$Line)
        $t = ([Environment]::ExpandEnvironmentVariables([string]$Line)).Trim()
        if ($t.StartsWith('"')) {
            $e = $t.IndexOf('"', 1)
            if ($e -gt 1) {
                $p = $t.Substring(1, $e - 1); $rest = $t.Substring($e + 1).Trim()
                if ($p -match '^\\\\') { return @{ Path = $p; Rest = $rest; How = 'unopened' } }
                if (Test-LocalFile $p) { return @{ Path = $p; Rest = $rest; How = 'quoted' } }
                if (Test-LocalFile ($p + '.exe')) { return @{ Path = ($p + '.exe'); Rest = $rest; How = 'quoted' } }
                return @{ Path = $p; Rest = $rest; How = 'unresolved' }
            }
        }
        if ($t -match '^\\\\') { return @{ Path = (($t -split '\s+', 2)[0]); Rest = ''; How = 'unopened' } }
        $i = 0
        while ($true) {
            $sp = $t.IndexOf(' ', $i)
            $cand = $t; $rest = ''
            if ($sp -ge 0) { $cand = $t.Substring(0, $sp); $rest = $t.Substring($sp + 1).Trim() }
            $tries = @($cand, ($cand + '.exe'))
            if ($cand -notmatch '\\') { $tries += @((Join-Path $sysDir $cand), (Join-Path $sysDir ($cand + '.exe')), (Join-Path $winDir $cand), (Join-Path $winDir ($cand + '.exe'))) }
            foreach ($c in $tries) {
                if (Test-LocalFile $c) { $how = 'prefix'; if ($cand -notmatch '\\') { $how = 'bare' }; return @{ Path = $c; Rest = $rest; How = $how } }
            }
            if ($sp -lt 0) { break }
            $i = $sp + 1
        }
        $f = $t -split '\s+', 2
        $r = ''; if ($f.Count -gt 1) { $r = $f[1] }
        return @{ Path = $f[0]; Rest = $r; How = 'unresolved' }
    }
    function Get-Where {
        param([string]$P)
        $l = $P.ToLowerInvariant()
        if ($l.StartsWith(($winDir + '\').ToLowerInvariant())) { return 'Windows' }
        if ($l -match '^[a-z]:\\program files( \(x86\))?\\') { return 'ProgramFiles' }
        if ($l -match '^[a-z]:\\programdata\\') { return 'ProgramData' }
        if ($l -match '^[a-z]:\\users\\') { return 'Users' }
        return 'other'
    }
    function Get-ProgramFacts {
        param([string]$P)
        if ($sigCache.ContainsKey($P)) { return $sigCache[$P] }
        $f = @{ Sig = '-'; Cn = '-'; Orig = '-' }
        try {
            $s = Get-AuthenticodeSignature -LiteralPath $P -EA Stop
            $f.Sig = [string]$s.Status
            if ($s.SignerCertificate) { $f.Cn = ($s.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1').Trim('"') }
        } catch { $f.Sig = 'unreadable' }
        try { $o = (Get-Item -LiteralPath $P -EA Stop).VersionInfo.OriginalFilename; if ($o) { $f.Orig = [string]$o } } catch { }
        $sigCache[$P] = $f
        return $f
    }
    $rows = New-Object System.Collections.Generic.List[object]
    foreach ($p in 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\Run', 'HKLM:\SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\RunOnce',
                   'HKCU:\Software\Microsoft\Windows\CurrentVersion\Run', 'HKCU:\Software\Microsoft\Windows\CurrentVersion\RunOnce') {
        try {
            $k = Get-Item -LiteralPath $p -EA Stop
            foreach ($n in @($k.GetValueNames())) { $rows.Add(@{ Src = 'run'; Name = ($p -replace '^.*\\Microsoft\\Windows\\CurrentVersion\\', '') + '\' + $n; Line = [string]$k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) }) }
        } catch [System.Management.Automation.ItemNotFoundException] {
            Say ('  (' + $p + ': key not present)')
        } catch { Say ('  [COULD NOT READ] ' + $p + ': ' + (($_.Exception.Message) -replace '\s+', ' ')) }
    }
    $shell = New-Object -ComObject WScript.Shell
    foreach ($dir in [Environment]::GetFolderPath('CommonStartup'), [Environment]::GetFolderPath('Startup')) {
        $items = @()
        try { $items = @(Get-ChildItem -LiteralPath $dir -Force -EA Stop) } catch { Say ('  [COULD NOT READ] ' + $dir + ': ' + (($_.Exception.Message) -replace '\s+', ' ')) }
        foreach ($i in $items) {
            if ($i.Extension -ieq '.lnk') { $l = $shell.CreateShortcut($i.FullName); $rows.Add(@{ Src = 'startup'; Name = $i.Name; Line = ('"' + $l.TargetPath + '" ' + $l.Arguments).Trim() }) }
            elseif ($i.Name -ine 'desktop.ini') { $rows.Add(@{ Src = 'startup'; Name = $i.Name; Line = ('"' + $i.FullName + '"') }) }
        }
    }
    foreach ($t in @(Get-ScheduledTask)) {
        foreach ($a in @($t.Actions)) {
            if ($a.CimClass.CimClassName -eq 'MSFT_TaskExecAction') {
                $x = ([string]$a.Execute).Trim().Trim('"')
                $rows.Add(@{ Src = 'task'; Name = ($t.TaskPath + $t.TaskName); Line = ('"' + $x + '" ' + [string]$a.Arguments).Trim() })
            }
        }
    }
    foreach ($s in @(Get-CimInstance -ClassName Win32_Service)) { if ($s.PathName) { $rows.Add(@{ Src = 'service'; Name = [string]$s.Name; Line = [string]$s.PathName }) } }
    $tally = @{}
    foreach ($r in $rows) {
        $np = Find-NamedProgram $r.Line
        $facts = @{ Sig = '-'; Cn = '-'; Orig = '-' }
        if ($np.How -ne 'unresolved' -and $np.How -ne 'unopened') { $facts = Get-ProgramFacts $np.Path }
        $k = $r.Src + '|' + $np.How + '|' + $facts.Sig
        if ($tally.ContainsKey($k)) { $tally[$k]++ } else { $tally[$k] = 1 }
        Say ('  [' + $r.Src + '] ' + $r.Name + ' :: program=' + $np.Path + ' [' + $np.How + '] :: sig=' + $facts.Sig + ' :: cn=' + $facts.Cn + ' :: orig=' + $facts.Orig + ' :: where=' + (Get-Where $np.Path) + ' :: args=' + $np.Rest)
    }
    Say '  -- tally (source|how found|signature) --'
    foreach ($k in @($tally.Keys | Sort-Object)) { Say ('  ' + $k + ' = ' + $tally[$k]) }
    Say ('  -- ' + $rows.Count + ' stored command line(s) in all --')
}

Section 'Services as the registry stores them (PR D: type, start, raw ImagePath, ServiceDll)' {
    # What the SCM starts, read from HKLM\SYSTEM\CurrentControlSet\Services
    # through the 64-bit view, never from the SCM's own text: every key's
    # Type, Start and ObjectName, the RAW ImagePath with its value kind (an
    # unexpanded REG_EXPAND_SZ is the fact), and the ServiceDll a shared
    # svchost.exe loads (under Parameters, or on the key itself). For a
    # svchost-hosted DLL, who signed it and the name it was built under.
    # Only a path on a local fixed drive is opened. Printed, never judged.
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $sk = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    $dne = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    $byClass = @{}
    $dllSig = @{}
    foreach ($n in @($sk.GetSubKeyNames())) {
        $k = $null
        try { $k = $sk.OpenSubKey($n) } catch { Say ('  ' + $n + ' :: [COULD NOT OPEN] ' + (($_.Exception.Message) -replace '\s+', ' ')); continue }
        if ($null -eq $k) { Say ('  ' + $n + ' :: [NOT OPENED]'); continue }
        $type = $k.GetValue('Type'); $start = $k.GetValue('Start'); $obj = $k.GetValue('ObjectName')
        $ip = $k.GetValue('ImagePath', $null, $dne); $ipk = '-'; if ($null -ne $ip) { $ipk = [string]$k.GetValueKind('ImagePath') }
        $sd = $null; $sdAt = '-'; $sdk = '-'
        $pk = $null; try { $pk = $k.OpenSubKey('Parameters') } catch { $sdAt = 'Parameters-unreadable' }
        if ($null -ne $pk) { $sd = $pk.GetValue('ServiceDll', $null, $dne); if ($null -ne $sd) { $sdAt = 'Parameters'; $sdk = [string]$pk.GetValueKind('ServiceDll') } }
        if ($null -eq $sd) { $sd = $k.GetValue('ServiceDll', $null, $dne); if ($null -ne $sd) { $sdAt = 'key'; $sdk = [string]$k.GetValueKind('ServiceDll') } }
        $cls = 'no-type'
        if ($null -ne $type) {
            $t = [int]$type
            if (($t -band 0xF) -ne 0 -and ($t -band 0xF0) -eq 0) { $cls = 'driver' }
            elseif (($t -band 0x40) -ne 0) { $cls = 'per-user' }
            elseif (($t -band 0x30) -ne 0) { $cls = 'win32' }
            else { $cls = 'other' }
        }
        if ($byClass.ContainsKey($cls)) { $byClass[$cls]++ } else { $byClass[$cls] = 1 }
        if ($cls -eq 'driver') { continue }
        $dllFacts = ''
        if ($null -ne $sd) {
            $dp = [Environment]::ExpandEnvironmentVariables([string]$sd)
            if (-not $dllSig.ContainsKey($dp)) {
                $f = @{ Sig = '-'; Cn = '-'; Orig = '-' }
                if ($dp -match '^[A-Za-z]:\\' -and (Test-Path -LiteralPath $dp -PathType Leaf)) {
                    try { $s2 = Get-AuthenticodeSignature -LiteralPath $dp -EA Stop; $f.Sig = [string]$s2.Status; if ($s2.SignerCertificate) { $f.Cn = ($s2.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1').Trim('"') } } catch { $f.Sig = 'unreadable' }
                    try { $o = (Get-Item -LiteralPath $dp -EA Stop).VersionInfo.OriginalFilename; if ($o) { $f.Orig = [string]$o } } catch { }
                } elseif ($dp -match '^\\\\') { $f.Sig = 'unopened' } else { $f.Sig = 'absent' }
                $dllSig[$dp] = $f
            }
            $df = $dllSig[$dp]
            $dllFacts = ' :: dll sig=' + $df.Sig + ' cn=' + $df.Cn + ' orig=' + $df.Orig
        }
        Say ('  ' + $n + ' :: ' + $cls + (' type=0x{0:X}' -f [int]$type) + ' start=' + [string]$start + ' obj=' + [string]$obj + ' :: image[' + $ipk + ']=' + [string]$ip + ' :: servicedll[' + $sdAt + '/' + $sdk + ']=' + [string]$sd + $dllFacts)
    }
    Say '  -- keys by class --'
    foreach ($c in @($byClass.Keys | Sort-Object)) { Say ('  ' + $c + ' = ' + $byClass[$c]) }
    Say '  -- svchost groups (HKLM\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost) --'
    Show-KeyIfThere 'HKLM:\SOFTWARE\Microsoft\Windows NT\CurrentVersion\Svchost'
}

Section 'Signatures of stock programs in System32' {
    foreach ($n in 'cmd.exe', 'conhost.exe', 'cscript.exe', 'explorer.exe', 'msiexec.exe', 'mshta.exe', 'regsvr32.exe', 'rundll32.exe', 'svchost.exe', 'wscript.exe', 'WindowsPowerShell\v1.0\powershell.exe', 'autochk.exe', 'ie4uinit.exe') {
        $p = Join-Path ([Environment]::GetFolderPath('System')) $n
        if (-not (Test-Path -LiteralPath $p -PathType Leaf)) { Say ('  ' + $p + ' :: not present'); continue }
        $sig = Get-AuthenticodeSignature -LiteralPath $p
        $subj = ''; if ($sig.SignerCertificate) { $subj = $sig.SignerCertificate.Subject }
        $vi = (Get-Item -LiteralPath $p).VersionInfo
        Say ('  ' + $p + ' :: ' + $sig.Status + ' :: ' + $sig.SignatureType + ' :: ' + $subj + ' :: OriginalFilename=' + $vi.OriginalFilename)
    }
}

Section 'MSIX signature files: the chain Windows builds for each, offline (boot_activesetup_check Test-PackageChain)' {
    # The tool's own function and its C# source, lifted from its syntax
    # tree, so what is measured is what the audit runs.
    $tp = (Resolve-Path -LiteralPath '.\tools\boot_activesetup_check.ps1').Path
    $ast = [System.Management.Automation.Language.Parser]::ParseFile($tp, [ref]$null, [ref]$null)
    foreach ($fn in 'Get-OneLine', 'Get-AsciiFold', 'Test-InList', 'Test-ChainStatusOk', 'Test-PinnedEnd', 'Get-StatusText', 'Get-PinnedRoots', 'Get-ImprintHasher', 'Test-PackageChain') {
        $f = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq $fn }, $false)
        . ([scriptblock]::Create($f.Extent.Text))
    }
    foreach ($vn in '$script:DzChainSource', '$script:MsRootThumbs', '$script:FoldEval') {
        $src = $ast.Find({ param($n) $n -is [System.Management.Automation.Language.AssignmentStatementAst] -and $n.Left.Extent.Text -ceq $vn }, $false)
        . ([scriptblock]::Create($src.Extent.Text))
    }
    Add-Type -AssemblyName System.Security
    $n = 0; $ok = 0; $roots = @{}
    foreach ($pk in @(Get-AppxPackage -AllUsers)) {
        $loc = [string]$pk.InstallLocation
        if (-not $loc) { continue }
        $sg = Join-Path $loc 'AppxSignature.p7x'
        if (-not (Test-Path -LiteralPath $sg -PathType Leaf)) { continue }
        $n++
        try {
            $sb = [IO.File]::ReadAllBytes($sg); $body = New-Object byte[] ($sb.Length - 4); [Array]::Copy($sb, 4, $body, 0, $body.Length)
            $cms = New-Object System.Security.Cryptography.Pkcs.SignedCms; $cms.Decode($body)
            $sw = [Diagnostics.Stopwatch]::StartNew()
            $r = Test-PackageChain $cms $body
            $sw.Stop()
            if ($r.Ok) { $ok++ }
            $key = [string]$r.Root + ' [' + [string]$r.RootThumb + ']'
            $roots[$key] = 1 + [int]$roots[$key]
            $leaf = $cms.SignerInfos[0].Certificate
            $eku = @(foreach ($x in $leaf.Extensions) { if ($x -is [System.Security.Cryptography.X509Certificates.X509EnhancedKeyUsageExtension]) { foreach ($o in $x.EnhancedKeyUsages) { $o.Value } } }) -join ','
            $stamp = @($cms.SignerInfos[0].UnsignedAttributes | ForEach-Object { $_.Oid.Value }) -join ','
            Say ('  ' + $pk.PackageFullName + ' :: kind=' + $pk.SignatureKind + ' :: ok=' + $r.Ok + ' status=' + $r.Status + ' :: signer=' + $leaf.Subject + ' :: notAfter=' + $leaf.NotAfter.ToString('yyyy-MM-dd') + ' :: eku=' + $eku + ' :: unsignedAttrs=' + $stamp + ' :: root=' + $key + ' :: stamped=' + $r.Stamped + ' at=' + $r.At + ' :: issuersCarried=' + $cms.Certificates.Count + ' :: ' + [int]$sw.Elapsed.TotalMilliseconds + ' ms' + $(if ($r.Why) { ' :: why=' + $r.Why } else { '' }))
        } catch { Say ('  ' + $pk.PackageFullName + ' :: [COULD NOT READ] ' + (($_.Exception.Message) -replace '\s+', ' ')) }
    }
    Say ('  -- ' + $n + ' package(s) with a signature file, ' + $ok + ' chain(s) trusted offline --')
    foreach ($k in @($roots.Keys | Sort-Object)) { Say ('  root ' + $k + ' x' + $roots[$k]) }
}

Section 'A folder an administrator makes under the system drive: who may write to it (C:\SecurityAudit)' {
    # THE ONE SECTION THAT WRITES: it makes a folder C:\dz_ci_acl_<pid> with
    # two files in it, reads who may write to them, tries the access rules a
    # fix would set, and removes the folder. doze_sec.bat makes
    # C:\SecurityAudit with a plain mkdir and then reads lists from it and
    # calls a batch file in it, elevated: the question is whether a standard
    # user of the PC can write there.
    $me = [Security.Principal.WindowsIdentity]::GetCurrent()
    Say ('  token: ' + $me.Name + ' ; elevated=' + (New-Object Security.Principal.WindowsPrincipal($me)).IsInRole([Security.Principal.WindowsBuiltInRole]::Administrator))
    function Show-Acl {
        param([string]$Label, [string]$Path)
        try {
            $acl = Get-Acl -LiteralPath $Path -EA Stop
            Say ('  [' + $Label + '] owner=' + [string]$acl.Owner + ' ; protected=' + [string]$acl.AreAccessRulesProtected)
            Say ('  [' + $Label + '] sddl=' + [string]$acl.Sddl)
            foreach ($r in @($acl.Access)) {
                Say ('  [' + $Label + ']   ' + [string]$r.AccessControlType + ' ' + [string]$r.IdentityReference + ' rights=' + [string]$r.FileSystemRights + ' inherited=' + [string]$r.IsInherited + ' inherit=' + [string]$r.InheritanceFlags + ' propagate=' + [string]$r.PropagationFlags)
            }
        } catch { Say ('  [' + $Label + '] Get-Acl failed: ' + (($_.Exception.Message) -replace '\s+', ' ')) }
        $ic = & icacls.exe $Path 2>&1 | Out-String
        Say ('  [' + $Label + '] icacls: ' + (($ic -replace '\s+', ' ').Trim()))
    }
    $sys = [string]$env:SystemDrive
    Show-Acl 'drive root' ($sys + '\')
    $existing = $sys + '\SecurityAudit'
    if (Test-Path -LiteralPath $existing) { Show-Acl 'SecurityAudit (already here)' $existing } else { Say '  SecurityAudit: not on this runner' }
    $probe = $sys + '\dz_ci_acl_' + $PID
    try {
        & cmd.exe /d /c ('mkdir "' + $probe + '" & mkdir "' + $probe + '\ThreatLists" & echo x> "' + $probe + '\ThreatLists\a.bat"') | Out-Null
        Show-Acl 'mkdir by cmd, as doze_sec.bat does' $probe
        Show-Acl 'a subfolder made the same way' ($probe + '\ThreatLists')
        Show-Acl 'a file echoed into it' ($probe + '\ThreatLists\a.bat')
        function Try-Step { param([string]$Label, [scriptblock]$Body) try { & $Body } catch { Say ('  [' + $Label + '] FAILED: ' + (($_.Exception.Message) -replace '\s+', ' ')) } }
        # MEASURED 2026-12-25: the same icacls line with /T left the file
        # already there with a protected, EMPTY rule list (nobody may open
        # it). So: the rules on the top folder only, then every child told
        # to inherit again.
        Try-Step 'candidate 1' {
            $o = & icacls.exe $probe /inheritance:r /grant:r '*S-1-5-32-544:(OI)(CI)F' '*S-1-5-18:(OI)(CI)F' '*S-1-5-32-545:(OI)(CI)RX' 2>&1 | Out-String
            Say ('  [candidate 1a: icacls /inheritance:r /grant:r, top folder only] exit=' + $LASTEXITCODE + ' :: ' + (($o -replace '\s+', ' ').Trim()))
            Show-Acl 'after 1a, the folder' $probe
            Show-Acl 'after 1a, the file made before (no reset yet)' ($probe + '\ThreatLists\a.bat')
            $o = & icacls.exe ($probe + '\*') /reset /T /C /L 2>&1 | Out-String
            Say ('  [candidate 1b: icacls <folder>\* /reset /T /C /L] exit=' + $LASTEXITCODE + ' :: ' + (($o -replace '\s+', ' ').Trim()))
            Show-Acl 'after 1b, the subfolder' ($probe + '\ThreatLists')
            Show-Acl 'after 1b, the file made before' ($probe + '\ThreatLists\a.bat')
            & cmd.exe /d /c ('echo y> "' + $probe + '\ThreatLists\b.bat" & mkdir "' + $probe + '\later"') | Out-Null
            Show-Acl 'a file made AFTER' ($probe + '\ThreatLists\b.bat')
            Show-Acl 'a folder made AFTER' ($probe + '\later')
        }
        Try-Step 'a child that carries its own rule' {
            # What /reset does to a child someone gave an explicit rule of
            # its own (Everyone: full), and to a child with inheritance off.
            $own = $probe + '\ThreatLists\own.bat'
            & cmd.exe /d /c ('echo z> "' + $own + '"') | Out-Null
            $o = & icacls.exe $own /inheritance:r /grant '*S-1-1-0:F' 2>&1 | Out-String
            Show-Acl 'a child given Everyone:F with inheritance off' $own
            $o = & icacls.exe ($probe + '\*') /reset /T /C /L 2>&1 | Out-String
            Say ('  [reset again] exit=' + $LASTEXITCODE)
            Show-Acl 'that child after /reset' $own
        }
        Try-Step 'a link inside the folder' {
            # A junction a standard user could have planted: does the walk
            # see it, and does /reset /L touch the link or its target?
            $tgt = $probe + '_target'
            [void](New-Item -ItemType Directory -Path $tgt -Force)
            & cmd.exe /d /c ('mklink /J "' + $probe + '\link" "' + $tgt + '"') | Out-Null
            foreach ($i in @(Get-ChildItem -LiteralPath $probe -Force)) { Say ('  [listing] ' + $i.Name + ' attributes=' + [string]$i.Attributes + ' linktype=' + [string]$i.LinkType) }
            Show-Acl 'the junction target BEFORE a reset through the tree' $tgt
            $o = & icacls.exe ($probe + '\*') /reset /T /C /L 2>&1 | Out-String
            Say ('  [reset with a junction in the tree] exit=' + $LASTEXITCODE + ' :: ' + (($o -replace '\s+', ' ').Trim()))
            Show-Acl 'the junction target AFTER' $tgt
            & cmd.exe /d /c ('rmdir "' + $probe + '\link" & rmdir /s /q "' + $tgt + '"') | Out-Null
        }
        Try-Step 'owner' {
            $o = & icacls.exe $probe /setowner '*S-1-5-32-544' /T /C /L 2>&1 | Out-String
            Say ('  [icacls /setowner Administrators /T /C /L] exit=' + $LASTEXITCODE + ' :: ' + (($o -replace '\s+', ' ').Trim()))
        }
        # Candidate 2: the same through .NET, on a second folder, so a tool
        # need not read icacls' words. Candidate 3: a folder MADE with its
        # rules, so there is no moment between mkdir and the rule.
        $sysRoot = [string]$env:SystemDrive
        $p2 = $sysRoot + '\dz_ci_acl2_' + $PID
        $p3 = $sysRoot + '\dz_ci_acl3_' + $PID
        $script:ds = $null
        Try-Step 'candidate 2' {
            $script:ds = New-Object System.Security.AccessControl.DirectorySecurity
            $script:ds.SetAccessRuleProtection($true, $false)
            $inh = [System.Security.AccessControl.InheritanceFlags]'ContainerInherit, ObjectInherit'
            $none = [System.Security.AccessControl.PropagationFlags]::None
            foreach ($pair in @(@('S-1-5-32-544', 'FullControl'), @('S-1-5-18', 'FullControl'), @($me.User.Value, 'ReadAndExecute'))) {
                $sid = New-Object System.Security.Principal.SecurityIdentifier($pair[0])
                $script:ds.AddAccessRule((New-Object System.Security.AccessControl.FileSystemAccessRule($sid, [System.Security.AccessControl.FileSystemRights]$pair[1], $inh, $none, 'Allow')))
            }
            $script:ds.SetOwner((New-Object System.Security.Principal.SecurityIdentifier('S-1-5-32-544')))
            Say ('  [candidate 2] the rule list as text: ' + $script:ds.GetSecurityDescriptorSddlForm('All'))
            [void](New-Item -ItemType Directory -Path $p2 -Force)
            [System.IO.Directory]::SetAccessControl($p2, $script:ds)
            Say '  [candidate 2: Directory.SetAccessControl on a folder already made] no error'
            Show-Acl 'after candidate 2' $p2
        }
        Try-Step 'candidate 3' {
            [void][System.IO.Directory]::CreateDirectory($p3, $script:ds)
            Say '  [candidate 3: Directory.CreateDirectory(path, DirectorySecurity)] no error'
            Show-Acl 'after candidate 3' $p3
            & cmd.exe /d /c ('echo q> "' + $p3 + '\f.txt"') | Out-Null
            Show-Acl 'a file made in the candidate 3 folder' ($p3 + '\f.txt')
        }
        Try-Step 'reading the rules back as a check would' {
            foreach ($t in @($probe, $p2, $p3)) {
                if (-not (Test-Path -LiteralPath $t)) { continue }
                $acl = Get-Acl -LiteralPath $t
                $who = @($acl.Access | ForEach-Object { try { $_.IdentityReference.Translate([System.Security.Principal.SecurityIdentifier]).Value } catch { [string]$_.IdentityReference } })
                Say ('  [SIDs named] ' + $t + ' :: ' + ($who -join ' ') + ' ; owner SID=' + (New-Object System.Security.Principal.NTAccount([string]$acl.Owner)).Translate([System.Security.Principal.SecurityIdentifier]).Value)
            }
        }
        Try-Step 'UAC on this runner' {
            $pol = Get-ItemProperty -LiteralPath 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -EA Stop
            Say ('  EnableLUA=' + [string]$pol.EnableLUA + ' ; ConsentPromptBehaviorAdmin=' + [string]$pol.ConsentPromptBehaviorAdmin + ' ; token groups holding Administrators: ' + ((@($me.Groups | Where-Object { $_.Value -eq 'S-1-5-32-544' }).Count)))
        }
        & cmd.exe /d /c ('rmdir /s /q "' + $p2 + '" & rmdir /s /q "' + $p3 + '"') 2>&1 | Out-Null
    } finally {
        & icacls.exe $probe /reset /T /C /L 2>&1 | Out-Null
        & cmd.exe /d /c ('rmdir /s /q "' + $probe + '"') 2>&1 | Out-Null
        Say ('  probe folder removed: ' + (-not (Test-Path -LiteralPath $probe)))
    }
}

$file = Join-Path (Get-Location).Path 'runner_facts.txt'
[IO.File]::WriteAllLines($file, $script:out.ToArray())
Write-Host ''
Write-Host ('Wrote ' + $script:out.Count + ' lines to ' + $file)

Section 'Service failure actions as the registry stores them (FailureActions, FailureCommand)' {
    # What the service manager does when a service fails: FailureActions is
    # a SERVICE_FAILURE_ACTIONS block (read here as a 20-byte header -- reset
    # period, two pointer slots, the action count, an offset -- then eight
    # bytes per action: type, delay; type 3 is "run a program"), and
    # FailureCommand is that program's command line. Printed raw (hex) and
    # decoded, every service that has either value, with its value kinds;
    # then sc.exe's own reading of the first services, so the decoding is
    # checked against Windows'. Printed, never judged.
    $hk = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, [Microsoft.Win32.RegistryView]::Registry64)
    $sk = $hk.OpenSubKey('SYSTEM\CurrentControlSet\Services')
    $dne = [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames
    $nFa = 0; $nCmd = 0; $nRun = 0; $nRunCmd = 0; $sizes = @{}; $types = @{}; $check = New-Object System.Collections.Generic.List[string]
    foreach ($n in @($sk.GetSubKeyNames())) {
        $k = $null
        try { $k = $sk.OpenSubKey($n) } catch { Say ('  ' + $n + ' :: [COULD NOT OPEN] ' + (($_.Exception.Message) -replace '\s+', ' ')); continue }
        if ($null -eq $k) { continue }
        $names = @($k.GetValueNames())
        $hasFa = $names -contains 'FailureActions'; $hasCmd = $names -contains 'FailureCommand'
        $hasRm = $names -contains 'RebootMessage'; $hasNc = $names -contains 'FailureActionsOnNonCrashFailures'
        if (-not ($hasFa -or $hasCmd -or $hasRm)) { continue }
        $line = '  ' + $n + ' :: type=' + [string]$k.GetValue('Type') + ' obj=' + [string]$k.GetValue('ObjectName')
        $runs = $false
        if ($hasFa) {
            $nFa++
            $fk = [string]$k.GetValueKind('FailureActions')
            $b = $k.GetValue('FailureActions')
            if ($b -is [byte[]]) {
                $sizes[[string]$b.Length] = 1 + [int]$sizes[[string]$b.Length]
                $hex = ($b | ForEach-Object { '{0:X2}' -f $_ }) -join ''
                $dec = ''
                if ($b.Length -ge 20) {
                    $reset = [BitConverter]::ToUInt32($b, 0); $p1 = [BitConverter]::ToUInt32($b, 4); $p2 = [BitConverter]::ToUInt32($b, 8)
                    $cnt = [BitConverter]::ToUInt32($b, 12); $off = [BitConverter]::ToUInt32($b, 16)
                    $acts = @()
                    for ($i = 0; $i -lt $cnt -and (20 + 8 * $i + 8) -le $b.Length; $i++) {
                        $at = [BitConverter]::ToUInt32($b, 20 + 8 * $i); $ad = [BitConverter]::ToUInt32($b, 24 + 8 * $i)
                        $types[[string]$at] = 1 + [int]$types[[string]$at]
                        if ($at -eq 3) { $runs = $true }
                        $acts += ('{0}@{1}ms' -f $at, $ad)
                    }
                    $dec = (' reset={0}s ptr1=0x{1:X} ptr2=0x{2:X} count={3} offset={4} actions=[{5}]' -f $reset, $p1, $p2, $cnt, $off, ($acts -join ' '))
                }
                $line += ' :: failureactions[' + $fk + ',' + $b.Length + ']=' + $hex + $dec
            } else { $line += ' :: failureactions[' + $fk + '] not bytes' }
        }
        if ($runs) { $nRun++ }
        if ($hasCmd) {
            $nCmd++; if ($runs) { $nRunCmd++ }
            $line += ' :: failurecommand[' + [string]$k.GetValueKind('FailureCommand') + ']=' + [string]$k.GetValue('FailureCommand', $null, $dne)
        }
        if ($hasRm) { $line += ' :: rebootmessage[' + [string]$k.GetValueKind('RebootMessage') + ']=' + [string]$k.GetValue('RebootMessage', $null, $dne) }
        if ($hasNc) { $line += ' :: nonCrash=' + [string]$k.GetValue('FailureActionsOnNonCrashFailures') }
        Say $line
        if ($check.Count -lt 6 -or $runs -or $hasCmd) { $check.Add($n) }
    }
    Say ('  -- {0} service(s) with FailureActions; {1} with FailureCommand; {2} with a run-a-program action; {3} with both --' -f $nFa, $nCmd, $nRun, $nRunCmd)
    Say ('  -- FailureActions sizes: ' + ((@($sizes.Keys | Sort-Object) | ForEach-Object { $_ + 'x' + $sizes[$_] }) -join ' ') + ' ; action types: ' + ((@($types.Keys | Sort-Object) | ForEach-Object { $_ + 'x' + $types[$_] }) -join ' ') + ' --')
    Say '  -- sc.exe qfailure for the first services, and every one with a command or a run action (Windows'' own reading) --'
    foreach ($n in @($check | Select-Object -First 24)) {
        $o = & sc.exe qfailure $n 2>&1 | Out-String
        Say ('  [sc qfailure ' + $n + '] ' + (($o -replace '\s+', ' ').Trim()))
    }
}

Section 'Programs that run what they are told, wherever Windows keeps them, and every System32 signature (the wider swap check)' {
    # The built-in names of the shells and script hosts, so the swap check's
    # table is measured; whether any System32 program is a link; and what it
    # costs to check every signature there.
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath '.\tools\accessibility_backdoor_check.ps1').Path, [ref]$null, [ref]$null)
    . ([scriptblock]::Create($ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-OwnName' }, $false).Extent.Text))
    $win = [Environment]::GetFolderPath('Windows')
    $hosts = 'cmd.exe', 'powershell.exe', 'powershell_ise.exe', 'pwsh.exe', 'wscript.exe', 'cscript.exe', 'mshta.exe', 'rundll32.exe', 'regsvr32.exe', 'msiexec.exe', 'wmic.exe', 'forfiles.exe', 'pcalua.exe', 'conhost.exe', 'OpenConsole.exe', 'explorer.exe', 'taskmgr.exe', 'mmc.exe', 'bash.exe', 'wsl.exe', 'ssh.exe', 'scriptrunner.exe', 'msbuild.exe', 'installutil.exe', 'regasm.exe', 'regsvcs.exe', 'cmstp.exe', 'schtasks.exe', 'at.exe', 'reg.exe', 'regedit.exe', 'regedt32.exe', 'certutil.exe', 'bitsadmin.exe', 'net.exe', 'net1.exe', 'control.exe', 'runas.exe', 'hh.exe', 'notepad.exe', 'curl.exe', 'ftp.exe', 'cdb.exe', 'winrs.exe', 'perfmon.exe', 'sc.exe'
    $spots = @("$win\System32", "$win\SysWOW64", $win, "$win\System32\WindowsPowerShell\v1.0", "$win\SysWOW64\WindowsPowerShell\v1.0", "$win\System32\wbem", "$win\SysWOW64\wbem", "$win\System32\OpenSSH", "$win\Microsoft.NET\Framework64\v4.0.30319", "$env:ProgramFiles\PowerShell\7")
    foreach ($h in $hosts) {
        $any = $false
        foreach ($d in $spots) { $p = Join-Path $d $h; if ([IO.File]::Exists($p)) { $any = $true; $o = Read-OwnName $p; Say ('  ' + $p + ' :: own=' + $o.State + '/' + $o.Orig + ' internal=' + $o.Internal) } }
        if (-not $any) { Say ('  ' + $h + ' :: in none of the folders looked in') }
    }
    foreach ($dir in 'System32', 'SysWOW64') {
        $files = @(Get-ChildItem -LiteralPath (Join-Path $win $dir) -Force | Where-Object { '.exe', '.com', '.scr' -contains $_.Extension })
        $att = @{}; $sg = @{}; $odd = @(); $sw = [Diagnostics.Stopwatch]::StartNew()
        foreach ($f in $files) {
            $a = [string][IO.File]::GetAttributes($f.FullName); $att[$a] = 1 + [int]$att[$a]
            if ($a -match 'ReparsePoint') { Say ('  reparse point: ' + $f.FullName + ' :: length=' + $f.Length + ' LinkType=[' + $f.LinkType + '] Target=[' + ($f.Target -join '|') + '] own=' + (Read-OwnName $f.FullName).Orig + ' :: ' + ((& fsutil.exe reparsepoint query $f.FullName 2>&1 | Out-String) -replace '\s+', ' ')); $global:LASTEXITCODE = 0 }
            $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
            $cn = [string]$s.Status + ' ' + $(if ($s.SignerCertificate) { ($s.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1') } else { '-' }); $sg[$cn] = 1 + [int]$sg[$cn]
            if ($cn -cne 'Valid Microsoft Windows') { $odd += ('  ' + $f.Name + ' :: ' + $cn) }
        }
        Say ('  -- ' + $dir + ': ' + $files.Count + ' programs, every signature read in ' + $sw.ElapsedMilliseconds + ' ms ; attributes: ' + ((@($att.Keys | Sort-Object) | ForEach-Object { $_ + ' x' + $att[$_] }) -join ' ; ') + ' ; signers: ' + ((@($sg.Keys | Sort-Object) | ForEach-Object { $_ + ' x' + $sg[$_] }) -join ' ; ') + ' --')
        foreach ($x in $odd) { Say $x }
    }
}

Section 'Built-in names of the programs in System32 and SysWOW64 (the swap check)' {
    # Which programs does a clean Windows keep under a name they were not
    # built with? Two readings of the built-in name: what .NET says (Windows
    # takes the strings from the language file beside the program, found by its
    # CURRENT name), and the version resource inside the program's own bytes.
    # Then the swap itself, in a scratch folder. Printed, never judged.
    # The audit's own reader, lifted from its syntax tree.
    $ast = [System.Management.Automation.Language.Parser]::ParseFile((Resolve-Path -LiteralPath '.\tools\accessibility_backdoor_check.ps1').Path, [ref]$null, [ref]$null)
    . ([scriptblock]::Create($ast.Find({ param($n) $n -is [System.Management.Automation.Language.FunctionDefinitionAst] -and $n.Name -ceq 'Read-OwnName' }, $false).Extent.Text))
    Add-Type -TypeDefinition @'
using System; using System.Runtime.InteropServices; using Microsoft.Win32.SafeHandles;
public static class DzRfLinks {
  [DllImport("kernel32.dll", SetLastError=true)] static extern bool GetFileInformationByHandle(SafeFileHandle h, [Out] byte[] b);
  public static int Count(string p) {
    using (var f = new System.IO.FileStream(p, System.IO.FileMode.Open, System.IO.FileAccess.Read, System.IO.FileShare.ReadWrite | System.IO.FileShare.Delete)) {
      var b = new byte[52]; if (!GetFileInformationByHandle(f.SafeFileHandle, b)) return -1; return BitConverter.ToInt32(b, 40);
    }
  }
}
'@
    $fold = { param([string]$s) ($s.Trim().ToLowerInvariant() -replace '\.mui$', '') }
    foreach ($dir in 'System32', 'SysWOW64') {
        $full = Join-Path ([Environment]::GetFolderPath('Windows')) $dir
        $files = @(Get-ChildItem -LiteralPath $full -File -Force | Where-Object { '.exe', '.com', '.scr' -contains $_.Extension })
        $tR = 0; $tH = 0; $sw = New-Object Diagnostics.Stopwatch
        $byHash = @{}; $st = @{}; $links = @{}; $bad = @(); $netDiff = 0; $netOnly = 0
        foreach ($f in $files) {
            $sw.Restart(); $o = Read-OwnName $f.FullName; $tR += $sw.ElapsedMilliseconds
            $net = [string]([Diagnostics.FileVersionInfo]::GetVersionInfo($f.FullName)).OriginalFilename
            $sw.Restart(); $h = (Get-FileHash -LiteralPath $f.FullName -Algorithm SHA256).Hash; $tH += $sw.ElapsedMilliseconds
            $byHash[$h] = @($byHash[$h] | Where-Object { $_ }) + $f.Name
            $lk = 'x'; try { $lk = [string][DzRfLinks]::Count($f.FullName) } catch { }
            $links[$lk] = 1 + [int]$links[$lk]
            $k = $o.State; if ($k -eq 'ok' -and -not $o.Orig) { $k = 'ok-noname' }; $st[$k] = 1 + [int]$st[$k]
            if ((& $fold $net) -cne (& $fold $o.Orig)) { $netDiff++ }
            if ((& $fold $o.Orig) -cne $f.Name.ToLowerInvariant()) {
                $s = Get-AuthenticodeSignature -LiteralPath $f.FullName
                $cn = '-'; if ($s.SignerCertificate) { $cn = ($s.SignerCertificate.Subject -replace '^CN=("[^"]*"|[^,]*).*$', '$1').Trim('"') }
                $bad += ('  ' + $f.Name + ' :: own=' + $o.State + '/' + $o.Orig + ' internal=' + $o.Internal + ' :: net=' + $net + ' :: links=' + $lk + ' :: ' + $s.Status + ' ' + $cn + ' ' + $o.Error)
            }
        }
        Say ('  -- ' + $full + ': ' + $files.Count + ' programs; ' + $bad.Count + ' whose own name is not their file name; .NET and the file''s own bytes differ for ' + $netDiff + '; own-name read ' + $tR + ' ms, hashing ' + $tH + ' ms --')
        Say ('  states: ' + ((@($st.Keys | Sort-Object) | ForEach-Object { $_ + '=' + $st[$_] }) -join ' ') + ' ; hard links: ' + ((@($links.Keys | Sort-Object) | ForEach-Object { $_ + 'x' + $links[$_] }) -join ' '))
        foreach ($b in $bad) { Say $b }
        Say '  -- same content under more than one name --'
        foreach ($h in $byHash.Keys) { if (@($byHash[$h]).Count -gt 1) { Say ('  ' + (@($byHash[$h]) -join ' = ')) } }
    }
    Say '  -- programs the sign-in screen can start --'
    $sys = [Environment]::GetFolderPath('System')
    foreach ($n in 'sethc.exe', 'utilman.exe', 'osk.exe', 'Magnify.exe', 'Narrator.exe', 'DisplaySwitch.exe', 'AtBroker.exe', 'LogonUI.exe', 'winlogon.exe', 'userinit.exe', 'EaseOfAccessDialog.exe', 'cmd.exe', 'taskmgr.exe') {
        $p = Join-Path $sys $n
        if (-not (Test-Path -LiteralPath $p)) { Say ('  ' + $n + ' :: not present'); continue }
        $o = Read-OwnName $p; Say ('  ' + $n + ' :: own=' + $o.State + '/' + $o.Orig + ' internal=' + $o.Internal + ' :: net=' + ([Diagnostics.FileVersionInfo]::GetVersionInfo($p)).OriginalFilename + ' :: signer=' + (Get-AuthenticodeSignature -LiteralPath $p).SignerCertificate.Subject + ' :: attributes=' + [IO.File]::GetAttributes($p))
    }
    Say '  -- program names written inside the sign-in screen''s own files --'
    foreach ($n in 'utilman.exe', 'sethc.exe', 'AtBroker.exe', 'EaseOfAccessDialog.exe', 'LogonUI.exe', 'winlogon.exe', 'authui.dll', 'LogonController.dll', 'Windows.UI.Logon.dll', 'credprovhost.dll', 'logoncli.dll') {
        $p = Join-Path $sys $n
        if (-not (Test-Path -LiteralPath $p)) { Say ('  ' + $n + ' :: not present'); continue }
        $by = [IO.File]::ReadAllBytes($p); $names = @{}
        foreach ($t in [Text.Encoding]::Unicode.GetString($by), [Text.Encoding]::Unicode.GetString($by, 1, $by.Length - 1), [Text.Encoding]::ASCII.GetString($by)) {
            foreach ($m in [regex]::Matches($t, '[A-Za-z0-9_%\\.-]{2,80}\.(exe|EXE|scr)(?![A-Za-z0-9])')) { $names[$m.Value] = 1 }
        }
        Say ('  ' + $n + ' :: ' + ((@($names.Keys) | Sort-Object) -join ' '))
    }
    Say '  -- a program compressed by Windows (compact.exe /exe) in a scratch folder: does its name say it is a link? --'
    $cz = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_compact_' + $PID); $null = New-Item -ItemType Directory -Path $cz
    try {
        $cf = Join-Path $cz 'utilman.exe'; Copy-Item -LiteralPath (Join-Path $sys 'utilman.exe') -Destination $cf
        Say ('  ' + ((& compact.exe /c /exe:xpress4k $cf 2>&1 | Out-String) -replace '\s+', ' '))
        Say ('  attributes=' + [IO.File]::GetAttributes($cf) + ' ; own=' + (Read-OwnName $cf).Orig + ' ; signature=' + (Get-AuthenticodeSignature -LiteralPath $cf).Status + ' ; ' + ((& fsutil.exe reparsepoint query $cf 2>&1 | Out-String) -replace '\s+', ' '))
        $global:LASTEXITCODE = 0   # fsutil answers 1 for "not a reparse point"
    } finally { Remove-Item -LiteralPath $cz -Recurse -Force -EA SilentlyContinue }
    Say '  -- the swap, in a scratch folder: cmd.exe or powershell.exe under another name, with and without that name''s language file --'
    $t = Join-Path ([IO.Path]::GetTempPath()) ('dz_rf_swap_' + $PID); $null = New-Item -ItemType Directory -Path $t
    try {
        foreach ($src in 'cmd.exe', 'WindowsPowerShell\v1.0\powershell.exe', 'taskmgr.exe') {
            foreach ($as in 'utilman.exe', 'sethc.exe') {
                foreach ($mui in 'none', 'target', 'both') {
                    $d = Join-Path $t ([guid]::NewGuid().ToString('N')); $null = New-Item -ItemType Directory -Path $d
                    Copy-Item -LiteralPath (Join-Path $sys $src) -Destination (Join-Path $d $as)
                    $got = 0
                    if ($mui -ne 'none') { foreach ($lang in @(Get-ChildItem -LiteralPath $sys -Directory | Where-Object { $_.Name -match '^[a-z]{2,3}-[A-Za-z]+' })) {
                        $m = Join-Path $lang.FullName ($as + '.mui')
                        if (Test-Path -LiteralPath $m) { $null = New-Item -ItemType Directory -Path (Join-Path $d $lang.Name) -Force; Copy-Item -LiteralPath $m -Destination (Join-Path $d $lang.Name); $got++ }
                    } }
                    if ($mui -eq 'both') { $sm = Join-Path (Join-Path $sys 'en-US') ((Split-Path $src -Leaf) + '.mui'); if (Test-Path -LiteralPath $sm) { $null = New-Item -ItemType Directory -Path (Join-Path $d 'en-US') -Force; Copy-Item -LiteralPath $sm -Destination (Join-Path (Join-Path $d 'en-US') ($as + '.mui')) -Force } }
                    $p = Join-Path $d $as; $o = Read-OwnName $p; $s = Get-AuthenticodeSignature -LiteralPath $p
                    Say ('  ' + $src + ' as ' + $as + ' [language file: ' + $mui + ', ' + $got + ' copied] :: net=' + ([Diagnostics.FileVersionInfo]::GetVersionInfo($p)).OriginalFilename + ' :: own=' + $o.State + '/' + $o.Orig + ' :: ' + $s.Status + ' ' + $s.SignatureType)
                }
            }
        }
    } finally { Remove-Item -LiteralPath $t -Recurse -Force -EA SilentlyContinue }
}
