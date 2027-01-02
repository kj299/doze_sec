# sig_provider_check.ps1 -- Section 13: who judges signatures for Windows?
# (T1553.003, SIP and trust provider hijacking)
#
# When anything asks Windows "is this file signed?", Windows looks up in the
# registry WHICH DLL and function answer, by kind of file and by step. An
# administrator who points one entry at another function makes altered
# files read as validly signed, for Explorer, for
# PowerShell, for antivirus tools that ask Windows, and for every signature
# check in this audit. MEASURED on a runner (build 26100, 2027-01-02):
#   * the entry that checks a program's hash pointed at ntdll!DbgUiContinue:
#     altered copies of seven Windows programs all read "Valid";
#   * the same for PowerShell scripts: altered signed scripts read "Valid";
#   * the FinalPolicy entry removed: nothing reads as signed any more, not
#     even Windows' own files.
# Administrators have full control of these keys; standard users can read them.
#
# TWO LAYERS, because each covers what the other cannot:
#   1. THE SETTING. Every registration under HKLM\SOFTWARE\Microsoft\
#      Cryptography\OID and \Providers\Trust that names a DLL, in the 64-bit
#      and the 32-bit view, is compared with a MEASURED table of what a clean
#      Windows holds. A judge that answers honestly for this audit's own test
#      file and lies about another is only seen here.
#   2. THE EFFECT. Windows is asked about a file that is known to be altered:
#      one byte of a copy of a Windows DLL, and of a signed script, is
#      changed. It must be refused. A judge replaced on the disk or in this
#      process is only seen here. The script half is done in memory; for a
#      program Windows gave the same answer for real and altered bytes in
#      memory (MEASURED), so that half writes one small file with no program
#      extension to the temporary folder and deletes it at once.
#
# THE RULE (pure, in ConvertTo-Entries, Get-EntryGrade and Get-ProvVerdict,
# pinned by -SelfTest; its first form let four changed judges read [OK]):
#   * only the value names Windows reads in THAT part of the registry count;
#     any other value beside them, or another kind of value, is a WARNING: a
#     decoy "Dll" next to the real "$DLL" once stood in for it;
#   * an entry Windows has, naming another DLL, another function of
#     wintrust.dll, or a function of its DLL made for another step ->
#     CRITICAL. WARNING instead where another Windows version may differ: an
#     unknown function of another judge's DLL, and, for entries that judge no
#     files, another of Windows' own DLLs in a folder of Windows;
#   * an entry Windows has, but named through a variable or without its folder
#     -> WARNING: which file is loaded can then be changed from outside;
#   * an entry no clean Windows was measured to have: [INFO] for a validly
#     signed DLL in Program Files or a DLL folder of Windows that does not
#     take over something Windows judges itself (a DLL of Windows only with a
#     function made for that step), or for a DLL that is not there. Anything
#     else is a WARNING;
#   * an entry Windows needs, gone -> WARNING; another one, gone -> [INFO];
#     the same for the DLLs themselves;
#   * the altered file accepted -> CRITICAL; Windows' own file refused ->
#     WARNING: signature answers mean nothing either way;
#   * a DLL the table names that is not Windows' own file, or is a link ->
#     CRITICAL; WARNING
#     when its signature says Microsoft; one raised gap when a Windows program
#     signed through a catalog is not confirmed either;
#   * a registration that could not be read, or a test that could not be
#     made -> a raised gap, never [OK].
# Text from the registry is compared by character code, never by language.
# No path from the registry is opened unless it is on a local drive and runs
# through no link.
#
# NOT SEEN: a judge that lies only about the attacker's own files while its
# registration and file are Windows' own (a patched process); the 32-bit view
# and WHICH judge Windows picks for a file are compared but not tested with an
# altered file; entries that rename an algorithm (CryptDllFindOIDInfo name no
# DLL); a judge that never answers holds this check up. The table is one
# build's (26100); a clean Server 2022 and a clean Windows 11 on ARM64 match it,
# Windows 10 was not measured.
#
# Markers: dz_sigprov_hit (CRITICAL) / _odd (WARNING) / _gap / _done (written
# last).
#
# Usage:
#   powershell -File tools\sig_provider_check.ps1 [-MarkerDir <dir>]
#   powershell -File tools\sig_provider_check.ps1 -SelfTest   (reads nothing)
#
# Windows PowerShell 5.1 compatible; pure ASCII. Changes nothing but that one
# temporary file.

[CmdletBinding()]
param(
    [string]$MarkerDir = $env:TEMP,
    [switch]$SelfTest,
    # With -SelfTest: stop at the first failed case (the mutation runner).
    [switch]$FailFast
)

$ErrorActionPreference = 'Continue'
if (-not $MarkerDir) { $MarkerDir = [IO.Path]::GetTempPath() }

# MEASURED on build 26100, both views: area|DLL|function|names. A DLL alone is
# in System32 (SysWOW64 for 32-bit programs); fw\ is the .NET Framework
# folder. The function field of a Usages line is alloc/free/default rule.
$script:KnownText = @'
OID\EncodingType 0\AggregateSSLHandshakeTime|securetimeaggregator.dll||DEFAULT
OID\EncodingType 0\CertDllLogMismatchPinRules|cryptui.dll||DEFAULT
OID\EncodingType 0\CertDllOpenStoreProv|cryptnet.dll|LdapProvOpenStore|#16,Ldap
OID\EncodingType 0\CertDllProtectedRootMessageBox|cryptui.dll||DEFAULT
OID\EncodingType 0\CertDllVerifyCertificateChainPolicy|cryptoss.dll|CertDllVerifyCTCertificateChainPolicy|#13
OID\EncodingType 0\CryptDllProtectPrompt|cryptui.dll||DEFAULT
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|AppxBundleSipCreateIndirectData|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|AppxSipCreateIndirectData|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|EappxBundleSipCreateIndirectData|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|EappxSipCreateIndirectData|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|ExtensionsSipCreateIndirectData|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|appxsip.dll|P7SipCreateIndirectData|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|dtrace.dll|DtSipCreateHash|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|esdsip.dll|EsdSipCreateHash|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|msisip.dll|MsiSIPCreateIndirectData|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|pwrshsip.dll|PsCreateHash|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|wintrust.dll|CryptSIPCreateIndirectData|{18B3C141-AE0D-40F9-9465-E542AFC1ABC7},{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllCreateIndirectData|wshext.dll|CreateIndirectData|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptSIPDllGetCaps|dtrace.dll|DtSipGetCaps|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllGetCaps|esdsip.dll|EsdSipGetCaps|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllGetCaps|wintrust.dll|CryptSIPGetCaps|{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllGetSealedDigest|wintrust.dll|CryptSIPGetSealedDigest|{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|AppxBundleSipGetSignedDataMsg|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|AppxSipGetSignedDataMsg|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|EappxBundleSipGetSignedDataMsg|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|EappxSipGetSignedDataMsg|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|ExtensionsSipGetSignedDataMsg|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|appxsip.dll|P7xSipGetSignedDataMsg|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|dtrace.dll|DtSipGetSignature|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|esdsip.dll|EsdSipGetSignature|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|msisip.dll|MsiSIPGetSignedDataMsg|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|pwrshsip.dll|PsGetSignature|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|wintrust.dll|CryptSIPGetSignedDataMsg|{18B3C141-AE0D-40F9-9465-E542AFC1ABC7},{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllGetSignedDataMsg|wshext.dll|GetSignedDataMsg|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|AppxBundleSipIsFileSupportedName|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|AppxSipIsFileSupportedName|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|EappxBundleSipIsFileSupportedName|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|EappxSipIsFileSupportedName|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|ExtensionsSipIsFileSupportedName|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|appxsip.dll|P7xSipIsFileSupportedName|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|dtrace.dll|DtSipIsMyFileType|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|esdsip.dll|EsdSipIsMyFileType|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|msisip.dll|MsiSIPIsMyTypeOfFile|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|pwrshsip.dll|PsIsMyFileType|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllIsMyFileType2|wshext.dll|IsFileSupportedName|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|AppxBundleSipPutSignedDataMsg|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|AppxSipPutSignedDataMsg|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|EappxBundleSipPutSignedDataMsg|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|EappxSipPutSignedDataMsg|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|ExtensionsSipPutSignedDataMsg|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|appxsip.dll|P7xSipPutSignedDataMsg|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|dtrace.dll|DtSipPutSignature|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|esdsip.dll|EsdSipPutSignature|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|msisip.dll|MsiSIPPutSignedDataMsg|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|pwrshsip.dll|PsPutSignature|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|wintrust.dll|CryptSIPPutSignedDataMsg|{18B3C141-AE0D-40F9-9465-E542AFC1ABC7},{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllPutSignedDataMsg|wshext.dll|PutSignedDataMsg|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|AppxBundleSipRemoveSignedDataMsg|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|AppxSipRemoveSignedDataMsg|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|EappxBundleSipRemoveSignedDataMsg|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|EappxSipRemoveSignedDataMsg|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|ExtensionsSipRemoveSignedDataMsg|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|appxsip.dll|P7xSipRemoveSignedDataMsg|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|dtrace.dll|DtSipDelSignature|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|esdsip.dll|EsdSipDelSignature|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|msisip.dll|MsiSIPRemoveSignedDataMsg|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|pwrshsip.dll|PsDelSignature|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|wintrust.dll|CryptSIPRemoveSignedDataMsg|{18B3C141-AE0D-40F9-9465-E542AFC1ABC7},{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllRemoveSignedDataMsg|wshext.dll|RemoveSignedDataMsg|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|AppxBundleSipVerifyIndirectData|{0F5F58B3-AADE-4B9A-A434-95742D92ECEB}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|AppxSipVerifyIndirectData|{0AC5DF4B-CE07-4DE2-B76E-23C839A09FD1}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|EappxBundleSipVerifyIndirectData|{D1D04F0C-9ABA-430D-B0E4-D7E96ACCE66C}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|EappxSipVerifyIndirectData|{CF78C6DE-64A2-4799-B506-89ADFF5D16D6}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|ExtensionsSipVerifyIndirectData|{1AD2DCB4-1FC8-42EF-8D9B-1EDFB2F7C75D}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|appxsip.dll|P7xSipVerifyIndirectData|{5598CFF1-68DB-4340-B57F-1CACF88C9A51}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|dtrace.dll|DtSipVerifyHash|{0F79DECF-0727-4F6D-8BA1-55616D16EE75}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|esdsip.dll|EsdSipVerifyHash|{9F3053C5-439D-4BF7-8A77-04F0450A1D9F}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|msisip.dll|MsiSIPVerifyIndirectData|{000C10F1-0000-0000-C000-000000000046}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|pwrshsip.dll|PsVerifyHash|{603BCC1F-4B59-4E08-B724-D2C6297EF351}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|wintrust.dll|CryptSIPVerifyIndirectData|{18B3C141-AE0D-40F9-9465-E542AFC1ABC7},{9BA61D3F-E73A-11D0-8CD2-00C04FC295EE},{C689AAB8-8E78-11D0-8C47-00C04FC295EE},{C689AAB9-8E78-11D0-8C47-00C04FC295EE},{C689AABA-8E78-11D0-8C47-00C04FC295EE},{DE351A42-8E59-11D0-8C47-00C04FC295EE},{DE351A43-8E59-11D0-8C47-00C04FC295EE}
OID\EncodingType 0\CryptSIPDllVerifyIndirectData|wshext.dll|VerifyIndirectData|{06C9E010-38CE-11D4-A2A3-00104BD35090},{1629F04E-2799-4DB5-8FE5-ACE10F17EBAB},{1A610570-38CE-11D4-A2A3-00104BD35090}
OID\EncodingType 0\CryptsvcDllCtrl|cryptcatsvc.dll||DEFAULT
OID\EncodingType 0\CryptsvcDllCtrl|crypttpmeksvc.dll||DEFAULT
OID\EncodingType 0\CryptsvcDllCtrl|webauthn.dll||DEFAULT
OID\EncodingType 0\GetSecureTime|securetimeaggregator.dll||DEFAULT
OID\EncodingType 1\CertDllVerifyCTLUsage|cryptnet.dll||DEFAULT
OID\EncodingType 1\CertDllVerifyRevocation|cryptnet.dll||DEFAULT
OID\EncodingType 1\CryptDllDecodeObject|cryptdlg.dll|DecodeAttrSequence|1.3.6.1.4.1.311.16.1.1
OID\EncodingType 1\CryptDllDecodeObject|cryptdlg.dll|DecodeRecipientID|1.3.6.1.4.1.311.16.4
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1CatMemberInfo2Decode|#2223,1.3.6.1.4.1.311.12.2.3
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1CatMemberInfoDecode|#2222,1.3.6.1.4.1.311.12.2.2
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1CatNameValueDecode|#2221,1.3.6.1.4.1.311.12.2.1
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1IntentToSealAttributeDecode|#2010,1.3.6.1.4.1.311.2.4.2
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SealingSignatureAttributeDecode|#2011,1.3.6.1.4.1.311.2.4.3
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SealingTimestampAttributeDecode|#2012,1.3.6.1.4.1.311.2.4.4
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcFinancialCriteriaInfoDecode|#2002,1.3.6.1.4.1.311.2.1.27
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcIndirectDataContentDecode|#2003,1.3.6.1.4.1.311.2.1.4
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcLinkDecode|#2005,#2008,#2009,1.3.6.1.4.1.311.2.1.20,1.3.6.1.4.1.311.2.1.25,1.3.6.1.4.1.311.2.1.28
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcMinimalCriteriaInfoDecode|#2001,1.3.6.1.4.1.311.2.1.26
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcPeImageDataDecode|#2004,1.3.6.1.4.1.311.2.1.15
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcSigInfoDecode|#2130,1.3.6.1.4.1.311.2.1.30
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcSpAgencyInfoDecode|#2000,1.3.6.1.4.1.311.2.1.10
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcSpOpusInfoDecode|#2007,1.3.6.1.4.1.311.2.1.12
OID\EncodingType 1\CryptDllDecodeObject|wintrust.dll|WVTAsn1SpcStatementTypeDecode|#2006,1.3.6.1.4.1.311.2.1.11
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssContentHintDecodeEx|1.2.840.113549.1.9.16.2.4
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssKeyExchPreferenceDecodeEx|1.2.840.113549.1.9.16.2.11
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssMLHistoryDecodeEx|1.2.840.113549.1.9.16.2.3
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssReceiptDecodeEx|1.2.840.113549.1.9.16.1.1
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssReceiptRequestDecodeEx|1.2.840.113549.1.9.16.2.1
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssSecurityLabelDecodeEx|1.2.840.113549.1.9.16.2.2
OID\EncodingType 1\CryptDllDecodeObjectEx|inetcomm.dll|EssSignCertificateDecodeEx|1.2.840.113549.1.9.16.2.12
OID\EncodingType 1\CryptDllEncodeObject|cryptdlg.dll|EncodeAttrSequence|1.3.6.1.4.1.311.16.1.1
OID\EncodingType 1\CryptDllEncodeObject|cryptdlg.dll|EncodeRecipientID|1.3.6.1.4.1.311.16.4
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1CatMemberInfo2Encode|#2223,1.3.6.1.4.1.311.12.2.3
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1CatMemberInfoEncode|#2222,1.3.6.1.4.1.311.12.2.2
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1CatNameValueEncode|#2221,1.3.6.1.4.1.311.12.2.1
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1IntentToSealAttributeEncode|#2010,1.3.6.1.4.1.311.2.4.2
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SealingSignatureAttributeEncode|#2011,1.3.6.1.4.1.311.2.4.3
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SealingTimestampAttributeEncode|#2012,1.3.6.1.4.1.311.2.4.4
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcFinancialCriteriaInfoEncode|#2002,1.3.6.1.4.1.311.2.1.27
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcIndirectDataContentEncode|#2003,1.3.6.1.4.1.311.2.1.4
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcLinkEncode|#2005,#2008,#2009,1.3.6.1.4.1.311.2.1.20,1.3.6.1.4.1.311.2.1.25,1.3.6.1.4.1.311.2.1.28
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcMinimalCriteriaInfoEncode|#2001,1.3.6.1.4.1.311.2.1.26
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcPeImageDataEncode|#2004,1.3.6.1.4.1.311.2.1.15
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcSigInfoEncode|#2130,1.3.6.1.4.1.311.2.1.30
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcSpAgencyInfoEncode|#2000,1.3.6.1.4.1.311.2.1.10
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcSpOpusInfoEncode|#2007,1.3.6.1.4.1.311.2.1.12
OID\EncodingType 1\CryptDllEncodeObject|wintrust.dll|WVTAsn1SpcStatementTypeEncode|#2006,1.3.6.1.4.1.311.2.1.11
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssContentHintEncodeEx|1.2.840.113549.1.9.16.2.4
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssKeyExchPreferenceEncodeEx|1.2.840.113549.1.9.16.2.11
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssMLHistoryEncodeEx|1.2.840.113549.1.9.16.2.3
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssReceiptEncodeEx|1.2.840.113549.1.9.16.1.1
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssReceiptRequestEncodeEx|1.2.840.113549.1.9.16.2.1
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssSecurityLabelEncodeEx|1.2.840.113549.1.9.16.2.2
OID\EncodingType 1\CryptDllEncodeObjectEx|inetcomm.dll|EssSignCertificateEncodeEx|1.2.840.113549.1.9.16.2.12
OID\EncodingType 1\CryptDllFormatObject|cryptdlg.dll|FormatPKIXEmailProtection|1.3.6.1.5.5.7.3.4
OID\EncodingType 1\CryptDllFormatObject|cryptdlg.dll|FormatVerisignExtension|2.5.29.32
Providers\Trust\CertCheck|cryptdlg.dll|CertTrustCertPolicy|{7801EBD0-CF4B-11D0-851F-0060979387EA}
Providers\Trust\CertCheck|wintrust.dll|SoftpubCheckCert|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{31D1ADC1-D329-11D1-8ED8-0080C76516C6},{573E31F8-AABA-11D0-8CCB-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{6078065b-8f22-4b13-bd9b-5b762776f386},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{A7F4C378-21BE-494e-BA0F-BB12C5D208C5},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{D41E4F1D-A407-11D1-8BC9-00C04FA30A41},{D41E4F1F-A407-11D1-8BC9-00C04FA30A41},{F750E6C3-38EE-11D1-85E5-00C04FC295EE},{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\Certificate|wintrust.dll|GenericChainCertificateTrust|{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\Certificate|wintrust.dll|HTTPSCertificateTrust|{573E31F8-AABA-11D0-8CCB-00C04FC295EE}
Providers\Trust\Certificate|wintrust.dll|WintrustCertificateTrust|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{31D1ADC1-D329-11D1-8ED8-0080C76516C6},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{6078065b-8f22-4b13-bd9b-5b762776f386},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{7801EBD0-CF4B-11D0-851F-0060979387EA},{A7F4C378-21BE-494e-BA0F-BB12C5D208C5},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{D41E4F1D-A407-11D1-8BC9-00C04FA30A41},{D41E4F1F-A407-11D1-8BC9-00C04FA30A41},{F750E6C3-38EE-11D1-85E5-00C04FC295EE}
Providers\Trust\Cleanup|cryptdlg.dll|CertTrustCleanup|{7801EBD0-CF4B-11D0-851F-0060979387EA}
Providers\Trust\Cleanup|wintrust.dll|DriverCleanupPolicy|{6078065b-8f22-4b13-bd9b-5b762776f386},{F750E6C3-38EE-11D1-85E5-00C04FC295EE}
Providers\Trust\Cleanup|wintrust.dll|SoftpubCleanup|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{573E31F8-AABA-11D0-8CCB-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\DiagnosticPolicy|wintrust.dll|SoftpubDumpStructure|{573E31F8-DDBA-11D0-8CCB-00C04FC295EE}
Providers\Trust\FinalPolicy|cryptdlg.dll|CertTrustFinalPolicy|{7801EBD0-CF4B-11D0-851F-0060979387EA}
Providers\Trust\FinalPolicy|fw\v2.0.50727\mscorsec.dll|CORPolicyEE|{31D1ADC1-D329-11D1-8ED8-0080C76516C6}
Providers\Trust\FinalPolicy|fw\v4.0.30319\mscorsecimpl.dll|CORPolicyEE|{A7F4C378-21BE-494e-BA0F-BB12C5D208C5}
Providers\Trust\FinalPolicy|ieframe.dll|CORLockDownProvider|{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}
Providers\Trust\FinalPolicy|urlmon.dll|CORPolicyProvider|{D41E4F1D-A407-11D1-8BC9-00C04FA30A41}
Providers\Trust\FinalPolicy|wintrust.dll|ConfigCiFinalPolicy|{6078065b-8f22-4b13-bd9b-5b762776f386}
Providers\Trust\FinalPolicy|wintrust.dll|DriverFinalPolicy|{F750E6C3-38EE-11D1-85E5-00C04FC295EE}
Providers\Trust\FinalPolicy|wintrust.dll|GenericChainFinalProv|{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\FinalPolicy|wintrust.dll|HTTPSFinalProv|{573E31F8-AABA-11D0-8CCB-00C04FC295EE}
Providers\Trust\FinalPolicy|wintrust.dll|SoftpubAuthenticode|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43}
Providers\Trust\Initialization|cryptdlg.dll|CertTrustInit|{7801EBD0-CF4B-11D0-851F-0060979387EA}
Providers\Trust\Initialization|wintrust.dll|DriverInitializePolicy|{6078065b-8f22-4b13-bd9b-5b762776f386},{F750E6C3-38EE-11D1-85E5-00C04FC295EE}
Providers\Trust\Initialization|wintrust.dll|SoftpubDefCertInit|{189A3842-3041-11D1-85E1-00C04FC295EE}
Providers\Trust\Initialization|wintrust.dll|SoftpubInitialize|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{31D1ADC1-D329-11D1-8ED8-0080C76516C6},{573E31F8-AABA-11D0-8CCB-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{A7F4C378-21BE-494e-BA0F-BB12C5D208C5},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{D41E4F1D-A407-11D1-8BC9-00C04FA30A41},{D41E4F1F-A407-11D1-8BC9-00C04FA30A41},{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\Message|wintrust.dll|SoftpubLoadMessage|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{31D1ADC1-D329-11D1-8ED8-0080C76516C6},{573E31F8-AABA-11D0-8CCB-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{6078065b-8f22-4b13-bd9b-5b762776f386},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{A7F4C378-21BE-494e-BA0F-BB12C5D208C5},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{D41E4F1D-A407-11D1-8BC9-00C04FA30A41},{D41E4F1F-A407-11D1-8BC9-00C04FA30A41},{F750E6C3-38EE-11D1-85E5-00C04FC295EE},{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\Signature|wintrust.dll|SoftpubLoadSignature|{00AAC56B-CD44-11D0-8CC2-00C04FC295EE},{189A3842-3041-11D1-85E1-00C04FC295EE},{31D1ADC1-D329-11D1-8ED8-0080C76516C6},{573E31F8-AABA-11D0-8CCB-00C04FC295EE},{573E31F8-DDBA-11D0-8CCB-00C04FC295EE},{6078065b-8f22-4b13-bd9b-5b762776f386},{64B9D180-8DA2-11CF-8736-00AA00A485EB},{A7F4C378-21BE-494e-BA0F-BB12C5D208C5},{C6B2E8D0-E005-11CF-A134-00C04FD7BF43},{D41E4F1D-A407-11D1-8BC9-00C04FA30A41},{D41E4F1F-A407-11D1-8BC9-00C04FA30A41},{F750E6C3-38EE-11D1-85E5-00C04FC295EE},{FC451C16-AC75-11D1-B4B8-00C04FB66EA0}
Providers\Trust\Usages||//{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}|1.3.6.1.5.5.7.3.3
Providers\Trust\Usages|wintrust.dll|SoftpubLoadDefUsageCallData/SoftpubFreeDefUsageCallData/{573E31F8-AABA-11D0-8CCB-00C04FC295EE}|1.3.6.1.4.1.311.10.3.3,1.3.6.1.5.5.7.3.1,1.3.6.1.5.5.7.3.2,2.16.840.1.113730.4.1
'@
# RECALLED, not measured: older Windows 10 keeps PowerShell's judge beside
# powershell.exe. Accepted there as well.
$script:OldPwrsh = 'sys\windowspowershell\v1.0\pwrshsip.dll'
# DLLs whose whole work in these entries is judging signatures.
$script:JudgeDlls = @('wintrust.dll', 'pwrshsip.dll', 'msisip.dll', 'appxsip.dll', 'wshext.dll')
# Without these nothing can be judged: the steps of the ordinary check, the two
# SIP functions for programs, PowerShell scripts, installers, catalogs and
# cabinets, and the check for withdrawn certificates.
$script:Generic = '{00aac56b-cd44-11d0-8cc2-00c04fc295ee}'
$script:Needed = @(
    foreach ($s in 'initialization', 'message', 'signature', 'certificate', 'certcheck', 'finalpolicy') { 'providers\trust\' + $s + '|' + $script:Generic }
    foreach ($g in '{c689aab8-8e78-11d0-8c47-00c04fc295ee}', '{603bcc1f-4b59-4e08-b724-d2c6297ef351}', '{000c10f1-0000-0000-c000-000000000046}', '{de351a43-8e59-11d0-8c47-00c04fc295ee}', '{c689aaba-8e78-11d0-8c47-00c04fc295ee}') {
        foreach ($s in 'getsigneddatamsg', 'verifyindirectdata') { 'oid\encodingtype 0\cryptsipdll' + $s + '|' + $g }
    }
    'oid\encodingtype 1\certdllverifyrevocation|default')
# MEASURED: a clean 64-bit Windows does not have these in its 32-bit view.
$script:Only64 = '\{0f79decf-0727-4f6d-8ba1-55616d16ee75\}\z|\\(aggregatesslhandshaketime|cryptsvcdllctrl|getsecuretime)\|default\z'
# Areas whose functions write, name or show things and judge nothing. Every
# other area is taken to have a say in what is trusted.
$script:Harmless = '\\(cryptdllencodeobject(ex)?|cryptdllformatobject|cryptdllfindoidinfo|cryptdllfindlocalizedname|cryptdllprotectprompt|certdllopenstoreprov)\z'
# Names Windows judges itself: a number, or an object identifier of RSA,
# elliptic curves, DSA, the older hashes, NIST, Microsoft, or X.509 itself.
$script:Standard = '\A#[0-9]+\z|\A(1\.2\.840\.(113549|10045|10040|10046)|1\.3\.(14\.3\.2|36\.3|132)|2\.16\.840\.1\.101\.3\.4|1\.3\.6\.1\.4\.1\.311|1\.3\.6\.1\.5\.5\.7|2\.5\.29|1\.3\.101|2\.23\.140)(\.|\z)'
# Program Files, as Windows names it; the live part asks Windows.
$script:ProgramDirs = @('c:\program files', 'c:\program files (x86)')
$script:MaxLines = 25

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

# A path from the registry is opened only on a local drive: opening one on
# another computer would connect to it and offer this account's sign-in.
function Get-PathLocality {
    param([string]$Path)
    $p = [string]$Path
    if ($p -cmatch '\A\\\\\?\\[A-Za-z]:\\') {
        if ($p.Contains('/') -or $p -cmatch '\\\.\.(\\|\z)') { return 'odd' }
        $p = $p.Substring(4)
    }
    $p = $p.Replace('/', '\')
    if ($p -cmatch '\A\\\\' -or $p -cmatch '\A\\\?\?\\UNC\\') { return 'remote' }
    if ($p.Length -lt 3 -or $p.Length -gt 32000) { return 'odd' }
    if ($p -cnotmatch '\A[A-Za-z]:\\') { return 'odd' }
    if ($p.Substring(2) -cmatch '[*?"<>|:\x00-\x1F]') { return 'odd' }
    $k = ''
    try {
        if ($script:DriveKindProbe) { $k = [string](& $script:DriveKindProbe $p.Substring(0, 1)) }
        else { $k = [string]([IO.DriveInfo]$p.Substring(0, 1)).DriveType }
    } catch { $k = '' }
    if ($k -ceq 'Fixed' -or $k -ceq 'Removable' -or $k -ceq 'Ram' -or $k -ceq 'CDRom') { return 'local' }
    if ($k -ceq 'Network') { return 'remote' }
    if ($k -ceq 'NoRootDirectory') { return 'absent' }
    return 'odd'
}

# May this path be opened? Only a 'local' one (Get-PathLocality). A caller
# that opens a \\?\C:\... form opens the same file, on the same drive
# (written with backslashes and no .. in it, which Windows takes as a
# literal name; \\.\C:\ and //?/C:/ are not accepted, because there a ..
# is resolved and can lead off the drive).
function Test-LocalFilePath {
    param([string]$Path)
    return ((Get-PathLocality $Path) -ceq 'local')
}

function Test-Same { param([string]$A, [string]$B) return [string]::Equals($A, $B, [StringComparison]::Ordinal) }

# PURE. Lower case for A-Z only. Any other character stays as it is, so text
# with one equals nothing on the table.
function ConvertTo-PlainLower {
    param([string]$s)
    if ($s -cmatch '\A[\x20-\x7E]*\z') { return $s.ToLowerInvariant() }
    $sb = New-Object Text.StringBuilder
    foreach ($c in $s.ToCharArray()) { if ([int]$c -ge 65 -and [int]$c -le 90) { [void]$sb.Append([char]([int]$c + 32)) } else { [void]$sb.Append($c) } }
    return $sb.ToString()
}

# PURE. The DLL an entry names -> @{ Short; Path; Bare; Var }. Short is the table's
# form; '?' marks a place the table never uses. Var: the variable it starts
# with. $Root: the Windows folder.
function Get-DllRef {
    param([string]$Raw, [string]$View, [string]$Root)
    if ($Raw.Length -eq 0) { return @{ Short = ''; Path = ''; Bare = $false; Var = '' } }
    $t = (ConvertTo-PlainLower $Raw).Replace('/', '\') -creplace '(?<!\A)\\{2,}', '\'; $var = ''; $w = (ConvertTo-PlainLower $Root).TrimEnd('\')
    # Windows fills in variables here, as the program that asks has them.
    $x86 = $script:ProgramDirs[$script:ProgramDirs.Count - 1]; $pf = $(if (Test-Same $View '32on64') { $x86 } else { $script:ProgramDirs[0] })
    foreach ($v in @(@('%systemroot%\', $w), @('%windir%\', $w), @('%programfiles%\', $pf), @('%commonprogramfiles%\', ($pf + '\common files')), @('%programfiles(x86)%\', $x86), @('%commonprogramfiles(x86)%\', ($x86 + '\common files')), @('%programw6432%\', $script:ProgramDirs[0]))) {
        if ($t.StartsWith($v[0], [StringComparison]::Ordinal)) { $t = $v[1] + '\' + $t.Substring($v[0].Length); $var = $v[0].TrimEnd('\'); break }
    }
    $sys = $w + $(if (Test-Same $View '32on64') { '\syswow64\' } else { '\system32\' })
    if ($t -cnotmatch '[\\:%]') {
        if ($t -cnotmatch '\.') { $t = $t + '.dll' }
        return @{ Short = $t; Path = $sys + $t; Bare = $true; Var = '' }
    }
    foreach ($p in $sys, ($w + '\system32\')) {
        if ($t.StartsWith($p, [StringComparison]::Ordinal)) {
            $rest = $t.Substring($p.Length)
            return @{ Short = $(if ($rest -cmatch '\\') { 'sys\' + $rest } else { $rest }); Path = $sys + $rest; Bare = $false; Var = $var }
        }
    }
    # RECALLED, not measured: an ARM64 Windows keeps its own .NET Framework in
    # FrameworkArm64, beside Framework64.
    foreach ($b in $(if (Test-Same $View '64') { '64', 'arm64' } else { '' })) {
        $fw = $w + '\microsoft.net\framework' + $b + '\'
        if ($t.StartsWith($fw, [StringComparison]::Ordinal)) { return @{ Short = 'fw\' + $t.Substring($fw.Length); Path = $t; Bare = $false; Var = $var } }
    }
    return @{ Short = '?' + $t; Path = $t; Bare = $false; Var = $var }
}

# PURE. The table's short form of a DLL as the full name a person can look up.
function Get-FullName {
    param([string]$Short, [string]$View, [string]$Root)
    if (-not $Short -or (Test-Same $Short 'wintrust.dll')) { return $Short }
    if ($Short -cmatch '\Afw\\') { return $Root + '\Microsoft.NET\Framework' + $(if (Test-Same $View '64') { '64' } else { '' }) + '\' + $Short.Substring(3) }
    return $Root + $(if (Test-Same $View '32on64') { '\SysWOW64\' } else { '\System32\' }) + $(if ($Short -cmatch '\Asys\\') { $Short.Substring(4) } else { $Short })
}

# PURE. A folder only administrators write to by default: Program Files, and
# the DLL folders of Windows themselves, not what lies below them (Tasks and
# spool\drivers\color there are open to others). A short (8.3) name or .. can
# lead anywhere, so neither counts. $Path comes from Get-DllRef.
function Test-SafeFolder {
    param([string]$Path, [string]$Root)
    if ($Path -cmatch '[~%]|\\\.{1,2}\\|\\\\|[ .]\\|\A\\') { return $false }
    foreach ($d in $script:ProgramDirs) { if ($Path.StartsWith(($d + '\'), [StringComparison]::Ordinal)) { return $true } }
    $w = (ConvertTo-PlainLower $Root).TrimEnd('\') + '\'
    if (-not $Path.StartsWith($w, [StringComparison]::Ordinal)) { return $false }
    return ($Path.Substring($w.Length) -cmatch '\A(system32|syswow64)\\(windowspowershell\\v1\.0\\)?[^\\]+\z|\Amicrosoft\.net\\framework(64|arm64)?\\v[0-9.]+\\[^\\]+\z')
}

# PURE. The table as a dictionary: 'area|name' -> list of @{ Dll; Func }.
function ConvertTo-KnownTable {
    param([string]$Text)
    $d = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($l in ($Text -split "`r?`n")) {
        if (-not $l) { continue }
        $f = $l.Split('|')
        foreach ($n in $f[3].Split(',')) {
            $k = (ConvertTo-PlainLower $f[0]) + '|' + (ConvertTo-PlainLower $n)
            if (-not $d.ContainsKey($k)) { $d[$k] = New-Object System.Collections.ArrayList }
            [void]$d[$k].Add(@{ Dll = (ConvertTo-PlainLower $f[1]); Func = $f[2] })
            if (Test-Same $f[1] 'pwrshsip.dll') { [void]$d[$k].Add(@{ Dll = $script:OldPwrsh; Func = $f[2] }) }
        }
    }
    return $d
}

# PURE. The steps the table uses each DLL's functions in, beside the same
# table: 'dll!function' -> list of areas, and every kind of file or rule it names.
function Get-KnownPairs {
    param($Known)
    $r = @{ Steps = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)); Names = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
    foreach ($k in $Known.Keys) {
        $a = $k.Substring(0, $k.IndexOf('|')); [void]$r.Names.Add($k.Substring($a.Length + 1))
        foreach ($w in $Known[$k]) {
            $p = $w.Dll + '!' + $w.Func
            if (-not $r.Steps.ContainsKey($p)) { $r.Steps[$p] = New-Object System.Collections.ArrayList }
            if (-not (Test-OnList $a $r.Steps[$p])) { [void]$r.Steps[$p].Add($a) }
        }
    }
    return $r
}

# PURE. A text value as Windows reads it: up to the first NUL. Returns @{ Text;
# Odd }, Odd when more follows, or when it holds a tab or another control
# character, which a clean Windows never has there. NULs at the very end are
# only a sloppy installer.
function Get-SeenText {
    param([string]$s)
    $s = $s.TrimEnd([char]0); $i = $s.IndexOf([char]0); $o = ($i -ge 0)
    if ($o) { $s = $s.Substring(0, $i) }
    foreach ($c in $s.ToCharArray()) { if ([int]$c -lt 0x20) { $o = $true } }
    return @{ Text = $s; Odd = $o }
}

# PURE. The values of one key -> the entries it makes. $Vals: value name ->
# @{ Kind; Data }. Only the names Windows reads THERE count: a decoy under the
# other family's name must not stand in for the real one. MEASURED: a clean
# Windows keeps exactly these names and kinds, so anything beside them is
# carried along in Extra and never read as clean.
function ConvertTo-Entries {
    param([string]$View, [string]$Area, [string]$Name, $Vals)
    $a = ConvertTo-PlainLower $Area; $trust = ($a -cmatch '\Aproviders\\trust(\\|\z)'); $usage = (Test-Same $a 'providers\trust\usages')
    $isList = (-not $trust -and (Test-Same (ConvertTo-PlainLower $Name) 'default'))
    $dllName = $(if ($trust) { '$dll' } else { 'dll' })
    $fns = $(if ($usage) { @('callbackallocfunction', 'callbackfreefunction', 'defaultid') } elseif ($trust) { @('$function') } elseif ($isList) { @() } else { @('funcname') })
    $mine = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $extra = New-Object System.Collections.ArrayList; $others = New-Object System.Collections.ArrayList; $touch = $false
    # Never $Vals.Keys: PowerShell answers that with the value NAMED Keys, and
    # one value of that name made a changed judge read [OK].
    $flags = $false
    foreach ($kv in $Vals.GetEnumerator()) {
        $n = [string]$kv.Key; $l = ConvertTo-PlainLower $n
        if ($l.Length -eq 0) { continue }
        if (Test-OnList $l (@($dllName) + $fns)) { $mine[$l] = $kv.Value; $touch = $true; continue }
        # A documented option: ask this one before Windows' own.
        if (-not $trust -and (Test-Same $l 'cryptflags') -and (Test-Same ([string]$kv.Value.Kind) 'DWord')) { $touch = $true; $flags = $true; continue }
        if (Test-OnList $l @('dll', '$dll', 'funcname', '$function', 'cryptflags', 'defaultid', 'callbackallocfunction', 'callbackfreefunction')) { $touch = $true }
        [void]$others.Add('a value "' + $n + '"')
    }
    $o = New-Object System.Collections.ArrayList
    if (-not $touch) { return ,$o }
    $dlls = @('')
    if ($mine.ContainsKey($dllName)) {
        $k = [string]$mine[$dllName].Kind; $x = $mine[$dllName].Data
        if ($isList) { $fits = (Test-Same $k 'MultiString') } else { $fits = (Test-OnList $k @('String', 'ExpandString')) }
        if (-not $fits) { [void]$extra.Add('its DLL as a value of the kind ' + $k) }
        $dlls = $(if (Test-OnList $k @('String', 'ExpandString', 'MultiString')) {
            # A list ends at its first empty text (documented), so Windows
            # does not see a DLL that stands after one.
            $ended = $false
            foreach ($s in @($x)) {
                $q = Get-SeenText ([string]$s)
                if ($q.Odd) { [void]$extra.Add('a hidden end or a control character in its DLL') }
                if ($q.Text.Length -eq 0) { $ended = $true } elseif ($ended) { [void]$extra.Add('"' + $q.Text + '" after the end of its list, where Windows does not read it') } else { $q.Text }
            }
        } else { '(a value of the kind ' + $k + ')' })
        $dlls = @($dlls)
        # An emptied list names nothing; an emptied single value is an entry.
        if (@($dlls).Count -eq 0) { if ($isList -and $extra.Count -eq 0 -and $others.Count -eq 0) { return ,$o }; $dlls = @('') }
    }
    $txt = @(foreach ($n in $fns) {
        if (-not $mine.ContainsKey($n)) { ''; continue }
        $k = [string]$mine[$n].Kind
        if (Test-OnList $k @('String', 'ExpandString')) { $q = Get-SeenText ([string]$mine[$n].Data); if ($q.Odd) { [void]$extra.Add('a hidden end or a control character in its function') }; $q.Text } else { [void]$extra.Add('its function as a value of the kind ' + $k); '(a value of the kind ' + $k + ')' }
    })
    # An identifier means the same in either case.
    if ($usage) { $txt[2] = ([string]$txt[2]).ToUpperInvariant() }
    # Names come last: a long one would push the rest out of the line.
    $extra.AddRange($others)
    foreach ($d in $dlls) { [void]$o.Add(@{ View = $View; Area = $Area; Name = $Name; Dll = $d; Func = ($txt -join '/'); List = $isList; Extra = ($extra -join ', '); Flags = $flags }) }
    return ,$o
}

# PURE. Plain words for what an entry judges.
function Get-Subject {
    param([string]$Area, [string]$Name)
    $n = ConvertTo-PlainLower $Name; $a = ConvertTo-PlainLower $Area
    if ($a -cmatch '\\cryptsipdll') {
        if (Test-Same $n '{c689aab8-8e78-11d0-8c47-00c04fc295ee}') { return 'the signatures of programs' }
        if (Test-Same $n '{603bcc1f-4b59-4e08-b724-d2c6297ef351}') { return 'the signatures of PowerShell scripts' }
        if (Test-Same $n '{000c10f1-0000-0000-c000-000000000046}') { return 'the signatures of installer packages (.msi)' }
        return 'the signatures of one kind of file'
    }
    if ($a -cmatch '\Aproviders\\trust') {
        if (Test-Same $n $script:Generic) { return 'every ordinary signature check' }
        return 'one kind of signature check'
    }
    return 'certificates and signed data'
}

function Test-OnList { param([string]$What, $List) foreach ($x in @($List)) { if (Test-Same $What ([string]$x)) { return $true } }; return $false }

# PURE but for the injected probe. $E: see ConvertTo-Entries (List: Windows
# keeps a list of DLLs there, and a product may add one). $Facts: path -> @{
# Place = local|link|remote|absent|odd; There; State = valid|none|strange|
# unread|unsigned; Os; Signer }. $Believe: do Windows' signature answers mean
# anything here? yes | no | unknown (nobody could test it). Returns @{ G = ok|hit|odd|listed|unread; Why; Want; Path; Own; Signer }.
# Own: it names Windows' own DLL as the table does.
function Get-EntryGrade {
    param($E, $Known, $Pairs, [string]$Root, [scriptblock]$Facts, [string]$Believe)
    $r = Get-PlainGrade $E $Known $Pairs $Root $Facts $Believe
    if ($E.Extra -and -not (Test-Same $r.G 'hit')) {
        $r.Why = $(if ((Test-Same $r.G 'ok') -or -not $r.Why) { '' } else { $r.Why + '; ' }) + 'the entry also holds ' + (ConvertTo-PrintableText $E.Extra) + ', which a clean Windows does not keep there'
        $r.G = 'odd'
    }
    # A product may ask to come first for its own kind of data. For anything
    # Windows has an answer to, that takes the answer over.
    if ($E.Flags -and -not (Test-Same $r.G 'hit')) {
        $nm = ConvertTo-PlainLower $E.Name
        if (-not (Test-Same $r.G 'listed') -or $nm -cmatch $script:Standard -or $Pairs.Names.Contains($nm)) {
            $r.Why = $(if ((Test-Same $r.G 'ok') -or -not $r.Why) { '' } else { $r.Why + '; ' }) + 'the entry also holds "CryptFlags", which puts its code before Windows'' own'
            $r.G = 'odd'
        }
    }
    return $r
}

function Get-PlainGrade {
    param($E, $Known, $Pairs, [string]$Root, [scriptblock]$Facts, [string]$Believe)
    $ref = Get-DllRef $E.Dll $E.View $Root
    $r = @{ G = ''; Why = ''; Want = ''; Path = $ref.Path; Own = $false; Signer = ''; Key = '' }
    $area = ConvertTo-PlainLower $E.Area; $name = ConvertTo-PlainLower $E.Name; $key = $area + '|' + $name; $r.Key = $key
    $want = @(); if ($Known.ContainsKey($key)) { $want = @($Known[$key]) }
    $sameDll = $false
    foreach ($w in $want) {
        if (Test-Same $w.Dll $ref.Short) {
            $sameDll = $true
            if (Test-Same $w.Func $E.Func) {
                $r.Own = $true; $r.G = 'ok'
                # MEASURED: only wintrust.dll is named without its folder.
                if ($ref.Bare -and -not (Test-Same $ref.Short 'wintrust.dll')) { $r.G = 'odd'; $r.Want = (Get-FullName $w.Dll $E.View $Root) + $(if ($w.Func) { ' ! ' + $w.Func } else { '' }); $r.Why = 'named without a folder, so a program may load a file of that name from a folder of its own' }
                # MEASURED: none of these holds a variable. Each program fills
                # one in from its own settings, which an account can change.
                elseif ($ref.Var) { $r.G = 'odd'; $r.Want = (Get-FullName $w.Dll $E.View $Root) + $(if ($w.Func) { ' ! ' + $w.Func } else { '' }); $r.Why = 'its folder is the variable ' + $ref.Var + ', which can be set to another folder' }
                return $r
            }
        }
    }
    if ($want.Count) { $r.Want = (Get-FullName $want[0].Dll $E.View $Root) + $(if ($want[0].Func) { ' ! ' + $want[0].Func } else { '' }) }
    $lowFunc = ConvertTo-PlainLower $E.Func; $steps = @(); if ($Pairs.Steps.ContainsKey($ref.Short + '!' + $E.Func)) { $steps = @($Pairs.Steps[$ref.Short + '!' + $E.Func]) }
    if ($want.Count -and $sameDll) {
        if (Test-OnList $want[0].Dll @('wintrust.dll', '')) { $r.G = 'hit'; $r.Why = $(if ($want[0].Dll) { 'another function of the same DLL' } else { 'another rule' }) }
        elseif ($lowFunc -cmatch '\Adll' -or ($steps.Count -and -not (Test-OnList $area $steps))) { $r.G = 'hit'; $r.Why = 'a function of the same DLL that is not made for this step' }
        else { $r.G = 'odd'; $r.Why = 'another function of the same DLL, which another Windows version may use' }
        return $r
    }
    if ($want.Count -and -not $want[0].Dll) { $r.G = 'hit'; $r.Why = 'a clean Windows names no DLL there'; return $r }
    if (-not $E.Dll) { $r.G = $(if ($want.Count -and -not $E.List) { 'hit' } else { 'odd' }); if ($E.List) { $r.Want = '' }; $r.Why = 'it names no DLL'; return $r }
    $f = & $Facts $ref.Path; $r.Signer = [string]$f.Signer
    $osOwn = ((Test-Same $Believe 'yes') -and (Test-Same $f.State 'valid') -and $f.Os -eq $true)
    $safe = Test-SafeFolder $ref.Path $Root; $here = (Test-Same $f.Place 'local')
    if ($want.Count -and -not $E.List) {
        # An entry Windows has, naming another DLL.
        $base = $ref.Short.Substring($ref.Short.LastIndexOf('\') + 1); $wBase = $want[0].Dll.Substring($want[0].Dll.LastIndexOf('\') + 1)
        if ($osOwn -and $safe -and (Test-Same $base $wBase)) { $r.G = 'odd'; $r.Why = 'Windows'' own file of the same name, in another folder'; return $r }
        # A DLL that only moved keeps the name of its function. Another name, in
        # a step that gives a verdict, is the known attack.
        $moved = $false; foreach ($w in $want) { if (Test-Same $w.Func $E.Func) { $moved = $true } }
        if (-not $moved -and $area -cmatch '\Aproviders\\trust\\|\\certdllverify') { $r.G = 'hit'; $r.Why = 'another DLL and another function'; return $r }
        # Nor does a product's folder ever hold the DLL Windows uses there.
        $inWin = $ref.Path.StartsWith((ConvertTo-PlainLower $Root) + '\', [StringComparison]::Ordinal)
        if ($here -and $safe -and $inWin -and $area -cnotmatch '\\cryptsipdll' -and -not (Test-OnList $want[0].Dll $script:JudgeDlls)) {
            # Not a judge of files: another Windows version may differ.
            if ($false -eq $f.There) { $r.G = 'odd'; $r.Why = 'another DLL, which is not there'; return $r }
            if ($null -eq $f.There -or (Test-Same $f.State 'unread')) { $r.G = 'unread'; $r.Why = 'it names another DLL than a clean Windows, and that DLL could not be read'; return $r }
            if (Test-Same $Believe 'no') { $r.G = 'odd'; $r.Why = 'another DLL, which could not be judged, because signature answers on this PC cannot be relied on'; return $r }
            if (Test-Same $Believe 'unknown') { $r.G = 'unread'; $r.Why = 'it names another DLL than a clean Windows, and whether that one is Windows'' own could not be tested'; return $r }
            if ($osOwn) { $r.G = 'odd'; $r.Why = 'another DLL of Windows, which another Windows version may use'; return $r }
        }
        $r.G = 'hit'; $r.Why = 'another DLL'; return $r
    }
    # An entry no clean Windows was measured to have.
    $r.Want = ''
    if (-not $here) {
        $r.G = 'odd'; $r.Why = $(if (Test-Same $f.Place 'remote') { 'its DLL is on another computer, and was not opened' } elseif (Test-Same $f.Place 'link') { 'its DLL is reached through a link, which this check does not follow' } else { 'its DLL is not at a plain place on a local drive, and was not opened' }); return $r
    }
    # One further along the path than Get-DllRef fills in.
    if ($ref.Path -cmatch '%') { $r.G = 'odd'; $r.Why = 'its path holds a variable this check cannot fill in, so which file is loaded is not known'; return $r }
    # Windows may add .dll, or drop a last dot or space, and load another file.
    if ($ref.Path -cnotmatch '\.[a-z0-9_]+\z') { $r.G = 'odd'; $r.Why = 'its file name has no ending such as .dll, so which file is loaded is not certain'; return $r }
    if (-not $safe) { $r.G = 'odd'; $r.Why = 'its DLL is not in Program Files or in a DLL folder of Windows, so an ordinary user may be able to replace it'; return $r }
    if ($null -eq $f.There) { $r.G = 'unread'; $r.Why = 'its DLL could not be looked at'; return $r }
    if (-not $f.There) {
        if ($ref.Bare) { $r.G = 'odd'; $r.Why = 'its DLL is named without a folder and is not in the Windows system folder, so any folder a program searches can supply it'; return $r }
        $r.G = 'listed'; $r.Why = 'its DLL is not there, so nothing is loaded'; return $r
    }
    if (Test-Same $Believe 'no') {
        # A lying judge calls a bad file good, so the opposite answer is kept.
        $r.G = 'odd'; $r.Why = $(if (Test-OnList $f.State @('none', 'unsigned', 'strange')) { 'its DLL does not read as validly signed' } else { 'its DLL could not be judged' }) + ', and signature answers on this PC cannot be relied on'; return $r
    }
    if (Test-Same $f.State 'unread') { $r.G = 'unread'; $r.Why = 'its DLL''s signature could not be read'; return $r }
    if (-not (Test-Same $f.State 'valid')) { $r.G = 'odd'; $r.Why = 'its DLL has no valid signature'; return $r }
    if (Test-Same $Believe 'unknown') { $r.G = 'unread'; $r.Why = 'its DLL was not judged, because whether Windows'' signature answers can be relied on could not be tested'; return $r }
    if ($null -eq $f.Os) { $r.G = 'unread'; $r.Why = 'Windows did not say whether its DLL is its own'; return $r }
    $harmless = ($area -cmatch $script:Harmless)
    if ($E.List -and -not $Known.ContainsKey($area + '|default') -and -not $harmless) { $r.G = 'odd'; $r.Why = 'a clean Windows keeps no list of DLLs for this step'; return $r }
    if ($f.Os -eq $true) {
        # A DLL of Windows is an answer only where its function is made for
        # this step: the known attack borrows one that always says yes.
        $made = ($harmless -or (Test-OnList $area $steps))
        $tail = $(if ($area -cmatch '\\cryptsipdll([a-z0-9]+)\z') { $Matches[1] } else { '' })
        if (-not $made -and $tail -and $lowFunc.EndsWith($tail, [StringComparison]::Ordinal)) { $made = $true }
        # The DLL's own name says nothing: a copy of any Windows file keeps its
        # signature under every name.
        if (-not $made -and $area -cmatch '\\cryptdlldecodeobject(ex)?\z' -and ($name -cnotmatch $script:Standard -or ((Test-OnList $ref.Short @('wintrust.dll', 'cryptdlg.dll', 'inetcomm.dll')) -and $lowFunc -cmatch 'decode(ex)?\z'))) { $made = $true }
        if (-not $made) { $r.G = 'odd'; $r.Why = 'it uses a function of Windows that is not known to be made for this step'; return $r }
        $r.G = 'listed'; $r.Why = 'a DLL of Windows'; return $r
    }
    if (-not $harmless -and $name -cmatch $script:Standard) { $r.G = 'odd'; $r.Why = 'it handles a standard kind of data, which Windows may judge itself'; return $r }
    if (-not $harmless -and -not $E.List -and $Pairs.Names.Contains($name)) { $r.G = 'odd'; $r.Why = 'it adds a step to a check that Windows makes by itself'; return $r }
    $r.G = 'listed'; $r.Why = 'validly signed'; return $r
}

# PURE. One half of the altered-file test: @{ Own; Altered; Error } holds the
# status of Windows' own file and of the altered copy.
function Get-TestGrade {
    param($C)
    if ($null -eq $C) { return 'none' }
    if ($C.Error) { return 'unread' }
    if (Test-Same $C.Altered 'Valid') { return 'lies' }
    if (-not (Test-Same $C.Own 'Valid')) { return 'broken' }
    if (Test-Same $C.Altered 'HashMismatch') { return 'works' }
    return 'broken'
}

# PURE. Which of the scripts that were tried speaks for this PC: one whose
# altered copy was accepted; else the first that reads as it should; else the
# first that does not. MEASURED: on a clean Server 2022 one of them, Defender.psd1,
# carries a signature and reads "NotSigned" all the same.
function Select-ScriptTest {
    param($Got)
    foreach ($c in @($Got)) { if ($c -and (Test-Same $c.Altered 'Valid')) { return $c } }
    foreach ($c in @($Got)) { if ($c -and (Test-Same $c.Own 'Valid') -and -not $c.Error) { return $c } }
    foreach ($c in @($Got)) { if ($c -and -not $c.Error) { return $c } }
    foreach ($c in @($Got)) { if ($c) { return $c } }
    return $null
}

function Get-KeyText {
    param($E)
    return ('HKLM\SOFTWARE\' + $(if (Test-Same $E.View '32on64') { 'WOW6432Node\' } else { '' }) + 'Microsoft\Cryptography\' + (ConvertTo-PrintableText $E.Area) + '\' + (ConvertTo-PrintableText $E.Name))
}
function Get-Asked { param($E) return ((ConvertTo-PrintableText $E.Dll) + $(if ($E.Func) { ' ! ' + (ConvertTo-PrintableText $E.Func) } else { '' })) }
function Get-Bits { param($E) return $(if (Test-Same $E.View '64') { '64-bit programs' } else { '32-bit programs' }) }

$script:Pairs = $null
$script:ByText = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
# An entry by its text alone, on the most favourable disk. The same text always
# gets the same grade, so it is worked out once.
$script:Sure = { param($p) @{ Place = 'local'; There = $true; State = 'valid'; Os = $true; Signer = '' } }
function Get-TextGrade {
    param($E, $Known, [string]$Root)
    if ($null -eq $script:Pairs) { $script:Pairs = Get-KnownPairs $Known }
    $t = [string]::Join("`n", @($Root, $E.View, $E.Area, $E.Name, $E.Dll, $E.Func, [string]$E.List, [string]$E.Extra, [string]$E.Flags))
    if (-not $script:ByText.ContainsKey($t)) { $script:ByText[$t] = Get-EntryGrade $E $Known $script:Pairs $Root $script:Sure 'yes' }
    return $script:ByText[$t]
}
# PURE but for the injected probe. $Entries: see Get-EntryGrade. $Unread: what
# could not be read. $Tests: @{ Program; Script } for Get-TestGrade, Catalogs =
# yes|no: does Windows confirm a file that is signed through a catalog only?
# Returns @{ Lines; Hit; Odd; Gap }.
function Get-ProvVerdict {
    param($Entries, $Unread, $Tests, $Known, [string]$Root, [string[]]$Views, [scriptblock]$Facts)
    $out = New-Object System.Collections.ArrayList; $r = @{ Hit = $false; Odd = $false; Gap = $false }
    $gaps = New-Object System.Collections.ArrayList
    # Every entry of the table, and every key above one.
    $ofWin = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    foreach ($kv in $Known.GetEnumerator()) { $q = ([string]$kv.Key).Replace('|', '\'); while ($q -and $ofWin.Add($q)) { $i = $q.LastIndexOf('\'); $q = $(if ($i -gt 0) { $q.Substring(0, $i) } else { '' }) } }
    # "<view>: <key> (<why>)". $shut: keys that did not open, so nothing below
    # them is known either. $half: keys of which only the values are unknown.
    $shut = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); $half = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $front = New-Object System.Collections.ArrayList; $back = New-Object System.Collections.ArrayList; $blind = $false
    foreach ($u in @($Unread)) {
        if (-not $u) { continue }
        $i = $u.IndexOf(': ', [StringComparison]::Ordinal); $j = $u.LastIndexOf(' (', [StringComparison]::Ordinal)
        if ($i -le 0 -or $j -le $i) { $blind = $true; [void]$front.Add((ConvertTo-PrintableText $u)); continue }
        $q = ConvertTo-PlainLower $u.Substring($i + 2, $j - $i - 2); $v = $u.Substring(0, $i) + '|' + $q
        if ($u.Substring($j).StartsWith(' (values: ', [StringComparison]::Ordinal)) { [void]$half.Add($v) } else { [void]$shut.Add($v) }
        # Those Windows has an entry at or below come first: a flood of others
        # must not push them out of the line.
        if ($ofWin.Contains($q)) { [void]$front.Add((ConvertTo-PrintableText $u)) } else { [void]$back.Add((ConvertTo-PrintableText $u)) }
    }
    $n = 0
    foreach ($u in $front) { [void]$gaps.Add($u) }
    foreach ($u in $back) { $n++; if ($n -le $script:MaxLines) { [void]$gaps.Add($u) } }
    if ($n -gt $script:MaxLines) { [void]$gaps.Add('and ' + ($n - $script:MaxLines) + ' more keys that are not among those of a clean Windows') }
    # Entries nobody can vouch for, by DLL: those of Windows first and all of
    # them, added ones up to the limit.
    $vagueWin = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal); $vagueNew = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    $all = @($Entries); if ($null -eq $script:Pairs) { $script:Pairs = Get-KnownPairs $Known }; $pairs = $script:Pairs

    $tp = Get-TestGrade $Tests.Program; $ts = Get-TestGrade $Tests.Script
    foreach ($p in @(@($tp, 'a program', $Tests.Program), @($ts, 'a PowerShell script', $Tests.Script))) {
        if (Test-Same $p[0] 'lies') {
            $r.Hit = $true
            [void]$out.Add('[CRITICAL] Windows accepts ' + $p[1] + ' that was altered after it was signed: this check changed one byte of a copy, and Windows called it validly signed. Something on this PC answers signature questions falsely (T1553.003).')
        } elseif (Test-Same $p[0] 'broken') {
            $r.Odd = $true
            [void]$out.Add('[WARNING] Windows does not judge the signature of ' + $p[1] + ' as it should: its own file reads "' + (ConvertTo-PrintableText $p[2].Own) + '" and an altered copy "' + (ConvertTo-PrintableText $p[2].Altered) + '", where a clean Windows says "Valid" and "HashMismatch" (T1553.003).')
        } elseif (Test-Same $p[0] 'unread') { [void]$gaps.Add('the test with an altered copy of ' + $p[1] + ' could not be made (' + (ConvertTo-PrintableText $p[2].Error) + ')') }
    }
    if (Test-Same $tp 'none') { [void]$gaps.Add('no Windows file with its own signature was found to test with') }

    # Entries first by the setting alone, on the most favourable disk: a hit
    # here stays one whatever the disk holds. While one judge is wrong, no
    # signature answer about another DLL is worth anything.
    $silent = (Test-Same ([string]$Tests.Catalogs) 'no')
    $believe = $(if (Test-Same $tp 'works') { 'yes' } elseif (Test-OnList $tp @('lies', 'broken')) { 'no' } else { 'unknown' })
    if ($silent -and (Test-Same $believe 'yes')) { $believe = 'unknown' }
    $first = New-Object System.Collections.ArrayList
    foreach ($e in $all) {
        $g = Get-TextGrade $e $Known $Root; [void]$first.Add($g); if (Test-Same $g.G 'hit') { $believe = 'no' }
    }

    $hits = New-Object System.Collections.ArrayList; $odds = New-Object System.Collections.ArrayList; $listed = New-Object System.Collections.ArrayList
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $files = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    $need = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal); foreach ($q in $script:Needed) { [void]$need.Add($q) }
    for ($i = 0; $i -lt $all.Count; $i++) {
        $e = $all[$i]; $g = $first[$i]
        # Clean and changed entries are so by their text; every other is asked
        # for again, now with what is really on the disk.
        if (-not (Test-OnList $g.G @('ok', 'hit'))) { $g = Get-EntryGrade $e $Known $pairs $Root $Facts $believe }
        # A list counts as there only while Windows' own DLL is on it.
        if ($g.Own -or -not $e.List) { [void]$seen.Add($e.View + '|' + $g.Key) }
        if ($g.Own -and $e.Dll) { if (-not $files.ContainsKey($g.Path)) { $files[$g.Path] = '' }; if ($need.Contains($g.Key)) { $files[$g.Path] = 'needed' } }
        if (Test-Same $g.G 'ok') { continue }
        if (Test-Same $g.G 'hit') { [void]$hits.Add(@{ E = $e; R = $g }) }
        elseif (Test-Same $g.G 'odd') { [void]$odds.Add(@{ E = $e; R = $g }) }
        elseif (Test-Same $g.G 'listed') { [void]$listed.Add(@{ E = $e; R = $g }) }
        else {
            $vg = $(if ($Known.ContainsKey($g.Key) -and -not $e.List) { ,$vagueWin } else { ,$vagueNew }); $tk = $g.Path + '|' + $e.View + '|' + $g.Why
            if ($vg.ContainsKey($tk)) { $vg[$tk].N++ } else { $vg[$tk] = @{ N = 1; T = ((ConvertTo-PrintableText $g.Path) + ' (' + (Get-Bits $e) + ', ' + $g.Why); K = (Get-KeyText $e) } }
        }
    }
    foreach ($kv in $vagueWin.GetEnumerator()) { [void]$gaps.Add($kv.Value.T + '; entries of Windows: ' + $kv.Value.N + ', the first ' + $kv.Value.K + ')') }
    $n = 0; foreach ($kv in $vagueNew.GetEnumerator()) { $n++; if ($n -le $script:MaxLines) { [void]$gaps.Add($kv.Value.T + '; added entries: ' + $kv.Value.N + ', the first ' + $kv.Value.K + ')') } }
    if ($n -gt $script:MaxLines) { [void]$gaps.Add('and ' + ($n - $script:MaxLines) + ' more added DLLs') }
    $n = 0
    foreach ($h in $hits) {
        $r.Hit = $true; $n++
        if ($n -gt $script:MaxLines) { [void]$out.Add('    also: ' + (Get-KeyText $h.E) + ' -> ' + (Get-Asked $h.E)); continue }
        [void]$out.Add('[CRITICAL] Windows was told to use the wrong code to judge ' + (Get-Subject $h.E.Area $h.E.Name) + ' (' + (Get-Bits $h.E) + '): it asks "' + (Get-Asked $h.E) + '", where a clean Windows asks "' + $(if ($h.R.Want) { $h.R.Want } else { 'no DLL' }) + '" (' + $h.R.Why + ', T1553.003). Registry: ' + (Get-KeyText $h.E))
    }
    $n = 0
    foreach ($h in $odds) {
        $r.Odd = $true; $n++
        if ($n -gt $script:MaxLines) { [void]$out.Add('    also: ' + (Get-KeyText $h.E) + ' -> ' + (Get-Asked $h.E)); continue }
        if ($h.R.Own -and -not $h.R.Want) { [void]$out.Add('[WARNING] The entry for ' + (Get-Subject $h.E.Area $h.E.Name) + ' (' + (Get-Bits $h.E) + ') names Windows'' own code, but ' + $h.R.Why + ' (T1553.003). Registry: ' + (Get-KeyText $h.E)) }
        elseif ($h.R.Want) { [void]$out.Add('[WARNING] The code that judges ' + (Get-Subject $h.E.Area $h.E.Name) + ' (' + (Get-Bits $h.E) + ') is not the one measured on a clean Windows: it is "' + (Get-Asked $h.E) + '", not "' + $h.R.Want + '" (' + $h.R.Why + ', T1553.003). Registry: ' + (Get-KeyText $h.E)) }
        else { [void]$out.Add('[WARNING] Code was added that Windows asks about ' + (Get-Subject $h.E.Area $h.E.Name) + ' (' + (Get-Bits $h.E) + '): "' + (Get-Asked $h.E) + '"; ' + $h.R.Why + ' (T1553.003). Registry: ' + (Get-KeyText $h.E)) }
    }
    # What must be there, and is not. An entry at or below a key that did not
    # open is not a missing one; every other still is.
    $isShut = {
        param($v, $k)
        $q = $k.Replace('|', '\'); if ($blind -or $half.Contains($v + '|' + $q)) { return $true }
        while ($q) { if ($shut.Contains($v + '|' + $q)) { return $true }; $i = $q.LastIndexOf('\'); $q = $(if ($i -gt 0) { $q.Substring(0, $i) } else { '' }) }
        return $false
    }
    $fewer = New-Object System.Collections.ArrayList
    foreach ($v in $Views) {
        $gone = @($script:Needed | Where-Object { -not $seen.Contains($v + '|' + $_) -and -not (& $isShut $v $_) })
        if ($gone.Count) { $r.Odd = $true; [void]$out.Add('[WARNING] ' + $gone.Count + ' of the entries Windows needs to judge signatures are missing, or no longer name Windows'' own DLL, for ' + (Get-Bits @{ View = $v }) + ', so Windows may not recognise signed files, or not notice a withdrawn certificate (T1553.003): ' + ($gone -join '; ')) }
        foreach ($k in $Known.Keys) {
            if ($seen.Contains($v + '|' + $k) -or (& $isShut $v $k) -or (Test-OnList $k $gone) -or ((Test-Same $v '32on64') -and $k -cmatch $script:Only64)) { continue }
            [void]$fewer.Add($(if (Test-Same $v '64') { '' } else { '32-bit ' }) + $k.Replace('|', '\'))
        }
    }
    if ($fewer.Count) { [void]$out.Add('[INFO] ' + $fewer.Count + ' entries the measured Windows has are not on this PC. That is usual on another Windows version; if this PC once had them, they were removed, and Windows no longer judges those kinds of file: ' + (@($fewer | Sort-Object | Select-Object -First 12) -join '; ') + $(if ($fewer.Count -gt 12) { '; and ' + ($fewer.Count - 12) + ' more' } else { '' })) }
    # The DLLs themselves. Only the altered-file test can rule out asking: a
    # changed entry, whichever it is, must not switch off this look. A lying
    # judge calls a bad file good, so "not Windows' own" counts all the same.
    $mad = (Test-OnList $tp @('lies', 'broken'))
    $away = New-Object System.Collections.ArrayList; $mute = New-Object System.Collections.ArrayList; $sick = New-Object System.Collections.ArrayList; $wrong = $r.Hit
    $told = $r.Hit; $n = 0; $whys = New-Object System.Collections.ArrayList
    $bad = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
    foreach ($p in @($files.Keys | Sort-Object)) {
        $f = & $Facts $p
        if ($false -eq $f.There) {
            if (Test-Same $files[$p] 'needed') { $r.Odd = $true; [void]$out.Add('[WARNING] ' + $p + ' is not on this PC. Windows needs it to judge signatures; without it some signed files are not recognised, or a withdrawn certificate is not noticed (T1553.003).') }
            else { [void]$away.Add($p) }
            continue
        }
        if (Test-Same $f.Place 'link') {
            $r.Hit = $true; $wrong = $true
            [void]$out.Add('[CRITICAL] ' + $p + ' helps to judge signatures for Windows, and it is a link to another file, which a clean Windows does not have there. Where it leads was not followed (T1553.003).'); continue
        }
        # What follows needs an answer about a signature.
        if ($mad) { continue }
        if ($null -eq $f.There -or -not (Test-Same $f.Place 'local') -or (Test-Same $f.State 'unread') -or ($f.There -and (Test-Same $f.State 'valid') -and $null -eq $f.Os)) { [void]$gaps.Add($p + ': its signature could not be read'); continue }
        if ((Test-Same $f.State 'valid') -and $f.Os -eq $true) { $n++; continue }
        $ms = ((Test-Same $f.State 'valid') -and $f.Signer -cmatch 'O=Microsoft Corporation(,|\z)')
        # With no catalog answering, a genuine DLL reads like this too.
        if ($silent -and ($ms -or (Test-Same $f.State 'unsigned'))) { [void]$mute.Add($p); continue }
        if ($ms) {
            $r.Odd = $true; [void]$out.Add('[WARNING] ' + $p + ' helps to judge signatures, and its signature says Microsoft, but Windows does not mark the file as its own (T1553.003).'); continue
        }
        $r.Hit = $true; if (Test-Same $f.State 'unsigned') { [void]$sick.Add($p) } else { $wrong = $true }
        $q = $(if (Test-Same $f.State 'valid') { 'it is signed by ' + (ConvertTo-PrintableText $f.Signer) } elseif (Test-Same $f.State 'unsigned') { 'it reads as not signed' } else { 'it has no valid signature' })
        if (-not $bad.ContainsKey($q)) { $bad[$q] = New-Object System.Collections.ArrayList; [void]$whys.Add($q) }; [void]$bad[$q].Add($p)
    }
    # Many at once for one reason is one thing that happened: one line, so it
    # cannot bury the line that says what. It stays CRITICAL and names each.
    foreach ($q in $whys) {
        if ($bad[$q].Count -le 3) { foreach ($p in $bad[$q]) { [void]$out.Add('[CRITICAL] ' + $p + ' helps to judge signatures for Windows, and the file is not Windows'' own: ' + $q + ' (T1553.003).') }; continue }
        # A wrong judge or a silent catalog fails most of them, and puts nobody
        # else's name on a file. Anything less is not explained away.
        $hint = $(if ($bad[$q].Count -gt $n -and -not $q.StartsWith('it is signed by', [StringComparison]::Ordinal)) { ' So many at once can also mean that one of the judges, or the signature catalogs, answer wrongly.' } elseif ($n) { ' ' + $n + ' others read as Windows'' own.' } else { '' })
        [void]$out.Add('[CRITICAL] ' + $bad[$q].Count + ' DLLs that help to judge signatures for Windows do not read as Windows'' own. Of each: ' + $q + '.' + $hint + ' The ones that do not (T1553.003): ' + ($bad[$q] -join ', '))
    }
    if ($mad) {
        if (-not $told) { [void]$gaps.Add('whether the DLLs that judge signatures are Windows'' own files (not asked, because the answers could not be relied on)') }
        else { [void]$out.Add('[INFO] Whether the DLLs that judge signatures are Windows'' own files was not asked: the answers could not be relied on.') }
    } elseif ($told -and $n) { [void]$out.Add('[INFO] ' + $n + ' DLLs that help to judge signatures read as Windows'' own, which proves nothing while the above stands.') }
    if ($mute.Count) { [void]$gaps.Add([string]$mute.Count + ' DLLs that help to judge signatures do not read as Windows'' own, and neither does a Windows program that is signed the same way. That usually means Windows'' signature catalogs did not answer: its Cryptographic Services service is stopped, or a catalog is damaged. Start that service and audit again. If this line is still here, open Command Prompt as administrator and run sfc /verifyonly (it changes nothing), and get help before you repair anything. A replaced one among them cannot be told apart: ' + ($mute -join ', ')) }
    elseif ($silent) { [void]$gaps.Add('Windows'' signature catalogs did not answer for a Windows program: look at the Cryptographic Services service') }
    if ($sick.Count) { [void]$out.Add('[INFO] A damaged signature catalog can make a genuine Windows file read as not signed. To tell, open Command Prompt as administrator and run: sfc /verifyonly (it changes nothing). If it finds no problem, the file is most likely genuine and its catalog is damaged; if it does, get help before you repair anything, because a repair removes the evidence.') }
    if ($r.Hit -and -not $wrong) {
        [void]$out.Add('[INFO] Until that is settled, do not rely on a "validly signed" or an [OK] about a signature in this report. Replacing such a file needs administrator rights: if it was replaced, treat this PC as compromised and get help from someone you trust.')
    } elseif ($r.Hit) {
        [void]$out.Add('[INFO] While this stands, no "validly signed" and no [OK] about a signature in this report can be relied on, in any section, and the same goes for other programs that ask Windows. Setting this up needs administrator rights, so treat this PC as compromised: stop using it for anything private, keep this report, and get help from someone you trust, or reinstall Windows from Microsoft''s own media. Do not delete or edit these entries by hand: with one gone, Windows stops recognising its own files.')
    } elseif ($r.Odd) {
        [void]$out.Add('[INFO] A security, signing or document product may add code here, and another Windows version may differ. If you do not recognise the DLL, ask the maker of the product it is installed with, and do not delete the entry by hand: with a wrong one gone, Windows can stop recognising its own files.')
    }
    if ($listed.Count) {
        $by = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
        foreach ($l in $listed) {
            $t = $(if (Test-Same $l.R.Why 'a DLL of Windows') { Get-Asked $l.E } else { ConvertTo-PrintableText $l.E.Dll }) + ' (' + $l.R.Why + $(if ((Test-Same $l.R.Why 'validly signed') -and $l.R.Signer) { ' by ' + (ConvertTo-PrintableText ($l.R.Signer -creplace '\A(CN="[^"]*"|CN=[^,]*).*\z', '$1')) } else { '' }) + ')'
            if ($by.ContainsKey($t)) { $by[$t]++ } else { $by[$t] = 1 }
        }
        [void]$out.Add('[INFO] Entries that a clean Windows was not measured to have (products add their own kinds of signed file). Listed, not checked further; look into a name you do not know, because an administrator can make any signature read as valid: ' + (@($by.Keys | Sort-Object | ForEach-Object { $_ + ' x' + $by[$_] }) -join '; '))
    }
    if ($away.Count) { [void]$out.Add('[INFO] DLLs Windows names there that are not on this PC, so nothing is loaded for them: ' + ($away -join '; ')) }
    if ($all.Count -eq 0 -and $gaps.Count -eq 0) { [void]$gaps.Add('no registration was found at all') }
    if ($gaps.Count) {
        $r.Gap = $true
        [void]$out.Add('[WARNING] Signature-judge check NOT performed in full -- ' + $gaps.Count + ' thing(s) could not be read or tested, so whether Windows'' signature answers can be relied on is not fully known (T1553.003): ' + ($gaps -join '; '))
    }
    if ($Tests.Left) { [void]$out.Add('[INFO] The altered test copy could not be deleted. It is harmless and nothing runs it; delete it yourself: ' + (ConvertTo-PrintableText $Tests.Left)) }
    if (Test-Same $ts 'none') { [void]$out.Add('[INFO] No signed Windows script was found to test with; the entries for scripts were compared, but not tested.') }
    if (-not ($r.Hit -or $r.Odd -or $r.Gap)) {
        [void]$out.Add('[OK] ' + $(if ($listed.Count -or $fewer.Count) { 'No entry of Windows that says who judges signatures was redirected (' } else { 'The code that judges signatures for Windows is Windows'' own (' }) + $all.Count + ' registrations compared), and Windows refused an altered copy of ' + $(if (Test-Same $ts 'works') { 'a program and of a script' } else { 'a program' }) + '.')
    } else { [void]$out.Add('[INFO] Signature judges: ' + $all.Count + ' registrations compared.') }
    $r.Lines = @($out.ToArray()); return $r
}

# PURE. The entries that are wrong by their text alone, as one line, or ''.
function Get-EarlyLine {
    param($Entries, $Known, [string]$Root)
    $bad = @(foreach ($e in @($Entries)) { if (Test-Same (Get-TextGrade $e $Known $Root).G 'hit') { (Get-KeyText $e) + ' -> ' + (Get-Asked $e) } })
    if ($bad.Count -eq 0) { return '' }
    return ('[CRITICAL] ' + $bad.Count + ' of the entries that say who judges signatures for Windows were changed (T1553.003): ' + (@($bad | Select-Object -First 5) -join '; ') + $(if ($bad.Count -gt 5) { '; and ' + ($bad.Count - 5) + ' more' } else { '' }) + '. Each is explained below; if nothing follows, the changed code ended this check when Windows was asked about a file.')
}

# PURE. What is printed and raised. A verdict that is not there is a gap, never
# silence.
function Get-Ending {
    param($V, [string]$Why)
    if ($null -eq $V -or @($V.Lines | Where-Object { $_ }).Count -eq 0) { $V = @{ Lines = @('[WARNING] Signature-judge check NOT performed -- the check failed before it produced a verdict (' + $Why + ') (T1553.003).'); Hit = $false; Odd = $false; Gap = $true } }
    return @{ Lines = @($V.Lines); V = $V }
}

# PURE. Where a program's embedded signature starts, or 0 when it has none.
function Get-SignatureOffset {
    param([byte[]]$Bytes)
    if ($Bytes.Length -lt 512 -or $Bytes[0] -ne 0x4D -or $Bytes[1] -ne 0x5A) { return 0 }
    $e = [BitConverter]::ToInt32($Bytes, 60)
    if ($e -lt 64 -or $e -gt ($Bytes.Length - 200)) { return 0 }
    $at = $e + 24 + $(if ([BitConverter]::ToUInt16($Bytes, $e + 24) -eq 0x20B) { 144 } else { 128 })
    $o = [BitConverter]::ToInt32($Bytes, $at); $n = [BitConverter]::ToInt32($Bytes, $at + 4)
    if ($o -lt 512 -or $n -le 0 -or $o -ge $Bytes.Length) { return 0 }
    return $o
}

# PURE. The name of what went wrong, not of PowerShell's wrapping around it.
function Get-Reason {
    param($Ex)
    while ($Ex.InnerException) { $Ex = $Ex.InnerException }
    return $Ex.GetType().Name
}

# Live. The DLL registrations of one view of the registry.
function Read-Registrations {
    param([string]$View, $Hive, $Into, $Unread)
    $base = 'SOFTWARE\Microsoft\Cryptography\'
    $todo = New-Object System.Collections.Stack
    foreach ($b in 'OID', 'Providers\Trust') { $todo.Push($b) }
    while ($todo.Count) {
        $at = [string]$todo.Pop(); $k = $null; $what = ''
        try {
            $k = $Hive.OpenSubKey($base + $at)
            if ($null -eq $k) { [void]$Unread.Add($View + ': ' + $at + ' (listed, but it does not open)'); continue }
            foreach ($c in $k.GetSubKeyNames()) { $todo.Push($at + '\' + $c) }
            # From here on only this key's own values can fail: the ones below
            # it are on the list already.
            $what = 'values: '
            $v = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
            foreach ($n in $k.GetValueNames()) { $v[$n] = @{ Kind = [string]$k.GetValueKind($n); Data = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } }
            $cut = $at.LastIndexOf('\'); if ($cut -lt 0) { continue }
            foreach ($e in (ConvertTo-Entries $View $at.Substring(0, $cut) $at.Substring($cut + 1) $v)) { [void]$Into.Add($e) }
        } catch { [void]$Unread.Add($View + ': ' + $at + ' (' + $what + (Get-Reason $_.Exception) + ')') }
        finally { if ($k) { $k.Close() } }
    }
}

# Live. Does a local path run through a link (or a placeholder)? Each part is
# asked about itself, from the drive down, before anything below it is: a link
# on a local drive can lead to another computer. Returns yes | no | unread.
function Get-LinkAnswer {
    param([string]$Path)
    $at = $Path.Substring(0, 2)
    foreach ($part in $Path.Substring(3).Split('\')) {
        if (-not $part) { continue }
        $at = $at + '\' + $part
        try { if ([IO.File]::GetAttributes($at) -band [IO.FileAttributes]::ReparsePoint) { return 'yes' } }
        catch {
            # Not there: the look at the file itself says so.
            if (Test-OnList (Get-Reason $_.Exception) @('FileNotFoundException', 'DirectoryNotFoundException')) { return 'no' }
            return 'unread'
        }
    }
    return 'no'
}

# Live. What is at a path: the one place this tool opens a path from the
# registry, and only on a local drive.
$script:FactCache = @{}
# PURE. What Windows said about a signature, in this tool's words. Any word
# that is not on the list is 'strange', never 'valid'.
function ConvertTo-SigState {
    param([string]$Status)
    if (Test-Same $Status 'Valid') { return 'valid' }
    if (Test-Same $Status 'NotSigned') { return 'unsigned' }
    if (Test-OnList $Status @('HashMismatch', 'NotTrusted')) { return 'none' }
    return 'strange'
}
function Get-DllFacts {
    param([string]$Path)
    if ($script:FactCache.ContainsKey($Path)) { return $script:FactCache[$Path] }
    $f = @{ Place = (Get-PathLocality $Path); There = $null; State = 'unread'; Os = $null; Signer = '' }
    $link = $(if (Test-LocalFilePath $Path) { Get-LinkAnswer $Path } else { '' })
    if (Test-Same $link 'yes') { $f.Place = 'link' }
    elseif (Test-Same $link 'no') {
        try { $i = Get-Item -LiteralPath $Path -Force -ErrorAction Stop; $f.There = (-not $i.PSIsContainer) }
        catch [System.Management.Automation.ItemNotFoundException] { $f.There = $false }
        catch { $f.There = $null }
        if ($f.There) {
            try {
                $s = Get-AuthenticodeSignature -LiteralPath $Path -ErrorAction Stop
                $f.Os = $s.IsOSBinary; if ($s.SignerCertificate) { $f.Signer = [string]$s.SignerCertificate.Subject }
                $f.State = ConvertTo-SigState ([string]$s.Status)
            } catch { $f.State = 'unread' }
        }
    }
    $script:FactCache[$Path] = $f
    return $f
}

# Live. Copies an earlier, interrupted run left behind: only files with the
# exact name this check gives them.
function Remove-OldCopies {
    param([string]$Dir)
    try { foreach ($o in [IO.Directory]::GetFiles($Dir, 'dz_sigtest_*.tmp')) { if ([IO.Path]::GetFileName($o) -cmatch '\Adz_sigtest_[0-9a-f]{32}\.tmp\z') { try { [IO.File]::Delete($o) } catch { } } } } catch { }
}

# Live. One byte of a copy of a small Windows DLL is changed, and Windows is
# asked about it. The copy has no program extension and is deleted at once.
# Not sfc.dll: malware has patched that one, and an antivirus could mind.
function Test-AlteredProgram {
    param([string]$SysDir)
    foreach ($n in 'psapi.dll', 'hal.dll', 'wintrust.dll', 'crypt32.dll') {
        $src = Join-Path $SysDir $n
        try { $b = [IO.File]::ReadAllBytes($src) } catch { continue }
        $o = Get-SignatureOffset $b; if ($o -le 0) { continue }
        $tmp = Join-Path ([IO.Path]::GetTempPath()) ('dz_sigtest_' + [guid]::NewGuid().ToString('N') + '.tmp'); $c = @{ Own = ''; Altered = ''; Error = ''; Left = '' }
        try {
            $c.Own = [string](Get-AuthenticodeSignature -LiteralPath $src -ErrorAction Stop).Status
            $x = [int]($o / 2); $b[$x] = $b[$x] -bxor 1
            $fs = New-Object IO.FileStream($tmp, [IO.FileMode]::CreateNew, [IO.FileAccess]::Write, [IO.FileShare]::None)
            try { $fs.Write($b, 0, $b.Length) } finally { $fs.Dispose() }
            $c.Altered = [string](Get-AuthenticodeSignature -LiteralPath $tmp -ErrorAction Stop).Status
        } catch { $c.Error = (Get-Reason $_.Exception) + ': ' + $_.Exception.Message }
        finally { try { [IO.File]::Delete($tmp) } catch { $c.Left = $tmp } }
        return $c
    }
    return $null
}

# Live. Does Windows confirm a program that is signed through a catalog only?
# yes | no | none (no such program was found). Nothing of this is in a judge.
function Test-CatalogAnswer {
    param([string]$SysDir)
    $seen = 'none'
    foreach ($n in 'where.exe', 'xcopy.exe', 'find.exe', 'sort.exe', 'whoami.exe', 'hostname.exe') {
        $src = Join-Path $SysDir $n
        try { $b = [IO.File]::ReadAllBytes($src) } catch { continue }
        if ((Get-SignatureOffset $b) -gt 0) { continue }
        try { $s = Get-AuthenticodeSignature -LiteralPath $src -ErrorAction Stop } catch { continue }
        if (Test-Same ([string]$s.Status) 'Valid') { return 'yes' }
        if (Test-Same ([string]$s.Status) 'NotSigned') { $seen = 'no' }
    }
    return $seen
}

# Live. The same for a signed script, in memory: nothing is written.
function Test-AlteredScript {
    param([string]$SysDir)
    $got = New-Object System.Collections.ArrayList
    $mods = Join-Path $SysDir 'WindowsPowerShell\v1.0\Modules'
    foreach ($n in 'Defender\Defender.psd1', 'ConfigDefender\ConfigDefender.psd1', 'DefenderPerformance\DefenderPerformance.psd1', 'ConfigDefenderPerformance\ConfigDefenderPerformance.psd1') {
        try { $b = [IO.File]::ReadAllBytes((Join-Path $mods $n)) } catch { continue }
        $c = @{ Own = ''; Altered = ''; Error = '' }
        try {
            $c.Own = [string](Get-AuthenticodeSignature -SourcePathOrExtension '.ps1' -Content $b -ErrorAction Stop).Status
            # Signed through a catalog only: nothing to test with.
            if ((Test-Same $c.Own 'NotSigned') -and [Text.Encoding]::ASCII.GetString($b).Replace([string][char]0, '').IndexOf('SIG # Begin', [StringComparison]::Ordinal) -lt 0) { continue }
            $b[40] = $b[40] -bxor 1
            $c.Altered = [string](Get-AuthenticodeSignature -SourcePathOrExtension '.ps1' -Content $b -ErrorAction Stop).Status
        } catch { $c.Error = (Get-Reason $_.Exception) + ': ' + $_.Exception.Message }
        [void]$got.Add($c)
        if ((Test-Same $c.Own 'Valid') -or (Test-Same $c.Altered 'Valid')) { break }
    }
    return (Select-ScriptTest $got)
}

if ($SelfTest) {
    $script:tFail = 0
    function T { param([string]$Name, [bool]$Ok, [string]$Show = '') if ($Ok) { '[OK]   ' + $Name } else { $script:tFail++; '[FAIL] ' + $Name + '   got: ' + $Show; if ($FailFast) { '[FAIL] sig_provider_check self-test: stopped at the first failed case.'; exit 1 } } }
    $tWin = 'C:\Windows'
    $script:tDisk = @{}
    # A pretend disk: a path it does not list is not there.
    $tProbe = {
        param($p)
        if ($script:tDisk.ContainsKey($p)) { return $script:tDisk[$p] }
        $pl = $(if ($p -cmatch '\A[a-zA-Z]:\\') { 'local' } elseif ($p -cmatch '\A\\\\') { 'remote' } else { 'odd' })
        return @{ Place = $pl; There = $(if ($pl -ceq 'local') { $false } else { $null }); State = 'unread'; Os = $null; Signer = '' }
    }
    function TFile { param([string]$State = 'valid', $Os = $true, [string]$Signer = 'CN=Microsoft Windows, O=Microsoft Corporation, L=Redmond, S=Washington, C=US', $There = $true) return @{ Place = 'local'; There = $There; State = $State; Os = $Os; Signer = $Signer } }
    $tKnown = ConvertTo-KnownTable $script:KnownText
    # A clean PC: every line of the table, in both views, as the runner spells
    # it. Built once for each set of views, then copied.
    $script:tMade = @{}
    function TClean {
        param([string[]]$Only = @('64', '32on64'))
        $ck = $Only -join '+'
        if (-not $script:tMade.ContainsKey($ck)) {
            $o = New-Object System.Collections.ArrayList
            foreach ($vw in $Only) {
                foreach ($ln in ($script:KnownText -split "`r?`n")) {
                    if (-not $ln) { continue }
                    $q = $ln.Split('|'); $d = $q[1]
                    if ($d.StartsWith('fw\', [StringComparison]::Ordinal)) { $d = 'C:\Windows\Microsoft.NET\Framework' + $(if ($vw -ceq '64') { '64' } else { '' }) + '\' + $d.Substring(3) }
                    elseif ($d -and $d -cne 'wintrust.dll') { $d = 'C:\Windows\' + $(if ($vw -ceq '32on64') { 'SysWOW64' } else { 'System32' }) + '\' + $d }
                    elseif ($d) { $d = 'WINTRUST.DLL' }
                    foreach ($nm in $q[3].Split(',')) { [void]$o.Add(@{ View = $vw; Area = $q[0]; Name = $nm; Dll = $d; Func = $q[2]; List = ($nm -ceq 'DEFAULT'); Extra = '' }) }
                }
            }
            $script:tMade[$ck] = @{ E = $o; P = @($o | ForEach-Object { (Get-DllRef $_.Dll $_.View $tWin).Path } | Sort-Object -Unique) }
        }
        $c = New-Object System.Collections.ArrayList; foreach ($en in $script:tMade[$ck].E) { [void]$c.Add($en.Clone()) }
        foreach ($pa in $script:tMade[$ck].P) { $script:tDisk[$pa] = TFile }
        return ,$c
    }
    function TGood { return @{ Program = @{ Own = 'Valid'; Altered = 'HashMismatch'; Error = '' }; Script = @{ Own = 'Valid'; Altered = 'HashMismatch'; Error = '' } } }
    function TRun {
        param($Ent, $Tst = (TGood), $Unr = @(), [string[]]$Vws = @('64', '32on64'))
        $w = Get-ProvVerdict $Ent $Unr $Tst $tKnown $tWin $Vws $tProbe
        $w.Text = @($w.Lines) -join "`n"; $w.M = (@(if ($w.Hit) { 'hit' }; if ($w.Odd) { 'odd' }; if ($w.Gap) { 'gap' }) -join ','); return $w
    }
    # The clean PC with one entry changed.
    function TSet {
        param([string]$Area, [string]$Name, [string]$Dll, [string]$Func, [string]$View = '64')
        $o = TClean; $n = 0
        foreach ($en in $o) { if ($en.View -ceq $View -and $en.Area -ceq $Area -and $en.Name -ceq $Name) { $en.Dll = $Dll; $en.Func = $Func; $n++ } }
        if ($n -ne 1) { throw "the table has $n entries for $Area $Name" }
        return ,$o
    }
    function TAdd {
        param([string]$Dll, [string]$Func, [string]$Area = 'OID\EncodingType 0\CryptSIPDllVerifyIndirectData', [string]$Name = '{11111111-2222-3333-4444-555555555555}', [bool]$List = $false)
        $o = TClean; [void]$o.Add(@{ View = '64'; Area = $Area; Name = $Name; Dll = $Dll; Func = $Func; List = $List }); return ,$o
    }
    $tVid = 'OID\EncodingType 0\CryptSIPDllVerifyIndirectData'; $tGsd = 'OID\EncodingType 0\CryptSIPDllGetSignedDataMsg'
    $tPe = '{C689AAB8-8E78-11D0-8C47-00C04FC295EE}'; $tPs = '{603BCC1F-4B59-4E08-B724-D2C6297EF351}'; $tGen = '{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}'
    $tNt = 'C:\Windows\System32\ntdll.dll'

    $tc = TClean; $w = TRun $tc
    T 'a clean Windows (every measured entry, both views): [OK], nothing raised, nothing listed' ($w.M -ceq '' -and $w.Text -cmatch '\A\[OK\] [^\n]*\z' -and $w.Text -cmatch ("\($($tc.Count) registrations")) ($w.M + ' ' + $w.Text)
    T 'the table holds what was measured: 638 registrations or more' ($tc.Count -ge 638) ([string]$tc.Count)
    $w = TRun (TClean @('32')) (TGood) @() @('32')
    T 'a clean 32-bit Windows: [OK]' ($w.M -ceq '') $w.Text

    $script:tDisk[('c:\windows\system32\ntdll.dll')] = TFile
    $w = TRun (TSet $tVid $tPe $tNt 'DbgUiContinue')
    T 'the known attack on programs (ntdll!DbgUiContinue): CRITICAL, naming both and the key, no [OK]' ($w.M -ceq 'hit' -and $w.Text -cmatch '(?m)^\[CRITICAL\] .*the signatures of programs \(64-bit programs\): it asks "C:\\Windows\\System32\\ntdll\.dll ! DbgUiContinue", where a clean Windows asks "wintrust\.dll ! CryptSIPVerifyIndirectData".*HKLM\\SOFTWARE\\Microsoft\\Cryptography\\OID\\EncodingType 0\\CryptSIPDllVerifyIndirectData\\\{C689AAB8' -and $w.Text -cnotmatch '(?m)^\[OK\]') $w.Text
    T 'and the reader is told that no signature answer counts, and not to delete the entry' ($w.Text -cmatch 'no "validly signed" and no \[OK\] about a signature in this report can be relied on' -and $w.Text -cmatch 'Do not delete or edit') $w.Text
    $w = TRun (TSet $tVid $tPs $tNt 'DbgUiContinue')
    T 'the known attack on PowerShell scripts: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'the signatures of PowerShell scripts') $w.Text
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' $tGen $tNt 'DbgUiContinue')
    T 'the final answer replaced: CRITICAL for every ordinary signature check' ($w.M -ceq 'hit' -and $w.Text -cmatch 'every ordinary signature check') $w.Text
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' $tGen 'WINTRUST.DLL' 'SoftpubCleanup')
    T 'the final answer pointed at another function of wintrust.dll: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPe 'WINTRUST.DLL' 'cryptsipverifyindirectdata')
    T 'a function name in other letters is another function: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPe 'C:\Windows\SysWOW64\ntdll.dll' 'DbgUiContinue' '32on64')
    T 'the 32-bit view alone replaced: CRITICAL, and it says WOW6432Node' ($w.M -ceq 'hit' -and $w.Text -cmatch '32-bit programs' -and $w.Text -cmatch 'WOW6432Node\\Microsoft\\Cryptography') $w.Text
    $w = TRun (TSet $tGsd $tPe 'C:\ProgramData\x\sip.dll' 'GetIt')
    T 'the signature itself fetched by an unknown DLL: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPe '\\host\share\sip.dll' 'V')
    T 'a DLL on another computer: CRITICAL, from the text alone' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPe '' 'CryptSIPVerifyIndirectData')
    T 'an entry emptied: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet 'Providers\Trust\Usages' '1.3.6.1.5.5.7.3.3' '' '//{11111111-2222-3333-4444-555555555555}')
    T 'code signing sent to another rule by its default: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet 'Providers\Trust\Usages' '1.3.6.1.5.5.7.3.3' 'evil.dll' '//{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}')
    T 'a DLL added where a clean Windows names none: CRITICAL' ($w.M -ceq 'hit') $w.Text

    # Look-alikes of a clean value.
    $tSoft = [string][char]0xAD; $tKel = [string][char]0x212A
    foreach ($q in @(@('a soft hyphen in the name', ('WINTRUST' + $tSoft + '.DLL')), @('a zero-width space', ('wintrust' + [char]0x200B + '.dll')), @('a soft hyphen in the folder', ('C:\Windows\' + $tSoft + 'System32\wintrust.dll')), @('a space after the name', 'WINTRUST.DLL '), @('a folder above System32', 'C:\Windows\System32\..\Temp\wintrust.dll'), @('wintrust.dll in Temp', 'C:\Windows\Temp\wintrust.dll'), @('a stream', 'C:\Windows\System32\wintrust.dll:x'), @('another drive', 'D:\Windows\System32\wintrust.dll'), @('a device path', '\\.\C:\Windows\System32\wintrust.dll'), @('a user''s variable', '%FOO%\wintrust.dll'))) {
        $w = TRun (TSet $tVid $tPe $q[1] 'CryptSIPVerifyIndirectData')
        T ('not wintrust.dll: ' + $q[0] + ' -> CRITICAL') ($w.M -ceq 'hit') $w.Text
    }
    $w = TRun (TSet $tVid '{1A610570-38CE-11D4-A2A3-00104BD35090}' ('C:\Windows\System32\wshe' + [char]0x0445 + 't.dll') 'VerifyIndirectData')
    T 'a foreign letter in a DLL''s name: CRITICAL, and the letter is printed by its number' ($w.M -ceq 'hit' -and $w.Text -cmatch '<U\+0445>') $w.Text
    $w = TRun (TSet $tVid $tPe 'WINTRUST.DLL' ('CryptSIPVerifyIndirectData' + $tSoft))
    T 'a soft hyphen in the function''s name is another function: CRITICAL' ($w.M -ceq 'hit') $w.Text
    T 'lower case is for A-Z only, and the rest of the text still gets it' ((Test-Same (ConvertTo-PlainLower ('A' + $tKel + 'Z')) ('a' + $tKel + 'z')) -and (Test-Same (ConvertTo-PlainLower 'ABZ') 'abz')) (ConvertTo-PrintableText (ConvertTo-PlainLower ('A' + $tKel + 'Z')))
    $w = TRun (TSet 'Providers\Trust\Usages' '1.3.6.1.5.5.7.3.3' $tNt '//{00AAC56B-CD44-11D0-8CC2-00C04FC295EE}')
    T 'one of Windows'' own DLLs where a clean Windows names none: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'names no DLL there') $w.Text
    foreach ($q in @(@('a full path', 'C:\Windows\System32\wintrust.dll'), @('two backslashes', 'C:\Windows\\System32\wintrust.dll'), @('forward slashes', 'C:/Windows/System32/wintrust.dll'), @('no extension', 'wintrust'))) {
        $w = TRun (TSet $tVid $tPe $q[1] 'CryptSIPVerifyIndirectData')
        T ('Windows'' own DLL written another way is clean: ' + $q[0]) ($w.M -ceq '') $w.Text
    }
    $w = TRun (TSet $tVid $tPe 'C:\Windows\System32\wintrust.dll' 'CryptSIPVerifyIndirectData' '32on64')
    T 'a 32-bit entry that says System32 is clean: Windows opens SysWOW64 for it' ($w.M -ceq '') $w.Text
    $script:tDisk['c:\windows\system32\windowspowershell\v1.0\pwrshsip.dll'] = TFile
    $w = TRun (TSet $tVid $tPs 'C:\Windows\System32\WindowsPowerShell\v1.0\pwrshsip.dll' 'PsVerifyHash')
    T 'older Windows 10 keeps PowerShell''s judge beside powershell.exe: clean' ($w.M -ceq '') $w.Text

    # Another Windows version.
    $w = TRun (TSet $tVid '{5598CFF1-68DB-4340-B57F-1CACF88C9A51}' 'C:\Windows\System32\AppxSip.dll' 'P7SipVerifyIndirectData')
    T 'the same DLL with another function, outside wintrust.dll: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch '(?m)^\[WARNING\] .*another Windows version may use') $w.Text
    $script:tDisk['c:\windows\system32\other.dll'] = TFile
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' '{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}' 'C:\Windows\System32\other.dll' 'CORLockDownProvider')
    T 'an entry outside the signature judges naming another DLL of Windows: a WARNING' ($w.M -ceq 'odd') $w.Text
    $script:tDisk['c:\windows\system32\other.dll'] = TFile 'none' $false ''
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' '{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}' 'C:\Windows\System32\other.dll' 'CORLockDownProvider')
    T 'the same with an unsigned DLL: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $script:tDisk['c:\windows\system32\sub\wintrust.dll'] = TFile
    $w = TRun (TSet $tVid $tPe 'C:\Windows\System32\sub\wintrust.dll' 'CryptSIPVerifyIndirectData')
    T 'wintrust.dll somewhere below System32, where a clean Windows never keeps it: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPe 'C:\Windows\SysWOW64\wintrust.dll' 'CryptSIPVerifyIndirectData')
    T 'the 32-bit wintrust.dll for 64-bit programs, which cannot load it: a WARNING' ($w.M -ceq 'odd') $w.Text
    $script:tDisk['c:\programdata\x\wintrust.dll'] = TFile
    $w = TRun (TSet $tVid $tPe 'C:\ProgramData\x\wintrust.dll' 'CryptSIPVerifyIndirectData')
    T 'a real copy of wintrust.dll in a folder users can write to: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tNoD = New-Object System.Collections.ArrayList; foreach ($en in (TClean)) { if ($en.Name -cne '{0F79DECF-0727-4F6D-8BA1-55616D16EE75}') { [void]$tNoD.Add($en) } }
    $w = TRun $tNoD
    T 'a Windows without DTrace''s entries: nothing raised, they are counted, and the [OK] claims less' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] 7 entries the measured Windows has are not on this PC' -and $w.Text -cmatch '(?m)^\[OK\] No entry of Windows') $w.Text

    # Entries that were added.
    $tOff = 'C:\Program Files\Common Files\Microsoft Shared\VBA\msosip.dll'
    $script:tDisk[(ConvertTo-PlainLower $tOff)] = TFile 'valid' $false 'CN=Microsoft Corporation, O=Microsoft Corporation, L=Redmond, S=Washington, C=US'
    $w = TRun (TAdd $tOff 'VBASIPVerify')
    T 'a product''s own validly signed DLL (Office''s, for macros): [INFO] with its signer, nothing raised' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] .*msosip\.dll \(validly signed by CN=Microsoft Corporation\) x1' -and $w.Text -cmatch '(?m)^\[OK\]') $w.Text
    $w = TRun (TAdd $tNt 'DbgUiContinue')
    T 'a new kind of file judged by an ordinary Windows function: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'not known to be made for this step') $w.Text
    $script:tDisk['c:\windows\system32\newsip.dll'] = TFile
    $w = TRun (TAdd 'C:\Windows\System32\newsip.dll' 'NewVerify')
    T 'a renamed copy of a Windows DLL keeps its signature, so "sip" in its name earns nothing: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'not known to be made for this step') $w.Text
    $w = TRun (TAdd 'C:\Windows\System32\newsip.dll' '')
    T 'the same without a function: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TRun (TAdd 'C:\Windows\System32\newsip.dll' 'NewSipVerifyIndirectData')
    T 'a DLL of a newer Windows with a function named for its step: [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'a DLL of Windows\) x1') $w.Text
    $script:tDisk['c:\program files\x\evil.dll'] = TFile 'none' $false ''
    $w = TRun (TAdd 'C:\Program Files\X\evil.dll' 'V')
    T 'an added DLL with no valid signature: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'has no valid signature') $w.Text
    $script:tDisk['c:\program files\x\evil.dll'] = TFile 'strange' $false ''
    $w = TRun (TAdd 'C:\Program Files\X\evil.dll' 'V')
    T 'an added DLL whose signature makes no sense: a WARNING' ($w.M -ceq 'odd') $w.Text
    $script:tDisk['c:\programdata\x\a.dll'] = TFile 'valid' $false 'CN=Some Company, O=Some Company'
    $w = TRun (TAdd 'C:\ProgramData\X\a.dll' 'V')
    T 'a signed one in a folder users can write to: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'an ordinary user may be able to replace it') $w.Text
    $w = TRun (TAdd '\\host\share\a.dll' 'V')
    T 'an added DLL on another computer: a WARNING, and it was not opened' ($w.M -ceq 'odd' -and $w.Text -cmatch 'was not opened') $w.Text
    $w = TRun (TAdd 'C:\Program Files\Gone\a.dll' 'V')
    T 'the DLL of a product that was removed: [INFO], nothing is loaded' ($w.M -ceq '' -and $w.Text -cmatch 'nothing is loaded\) x1') $w.Text
    $w = TRun (TAdd 'gone.dll' 'V')
    T 'a missing DLL named without a folder: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'named without a folder') $w.Text
    $script:tDisk['c:\program files\x\held.dll'] = TFile 'unread' $null ''
    $w = TRun (TAdd 'C:\Program Files\X\held.dll' 'V')
    T 'an added DLL that could not be read: a gap, never [OK]' ($w.M -ceq 'gap' -and $w.Text -cnotmatch '(?m)^\[OK\]') $w.Text
    $script:tDisk['c:\program files\x\held.dll'] = TFile 'unread' $null '' $null
    $w = TRun (TAdd 'C:\Program Files\X\held.dll' 'V')
    T 'an added DLL that could not be looked at: a gap' ($w.M -ceq 'gap') $w.Text
    $script:tDisk['c:\program files\x\held.dll'] = TFile 'valid' $null 'CN=X'
    $w = TRun (TAdd 'C:\Program Files\X\held.dll' 'V')
    T 'Windows does not say whose an added DLL is: a gap' ($w.M -ceq 'gap') $w.Text
    $script:tDisk['c:\program files\validator\rev.dll'] = TFile 'valid' $false 'CN="Some, Inc.", O="Some, Inc."'
    $w = TRun (TAdd 'C:\Program Files\Validator\rev.dll' '' 'OID\EncodingType 1\CertDllVerifyRevocation' 'DEFAULT' $true)
    T 'a product''s revocation checker beside Windows'' own: [INFO] with its whole name' ($w.M -ceq '' -and $w.Text -cmatch 'by CN="Some, Inc\."\) x1') $w.Text
    $w = TRun (TAdd $tNt '' 'OID\EncodingType 1\CertDllVerifyRevocation' 'DEFAULT' $true)
    T 'an ordinary Windows DLL added to the revocation list: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TRun (TAdd $tNt 'Any' 'OID\EncodingType 1\CryptDllDecodeObject' '1.2.3.4')
    T 'a DLL of Windows added to read certificates: [INFO]' ($w.M -ceq '') $w.Text
    $script:tDisk['c:\program files\x\evil.dll'] = TFile 'none' $false ''
    $w = TRun (TAdd 'C:\Program Files\X\evil.dll' 'Any' 'OID\EncodingType 1\CryptDllDecodeObject' '1.2.3.4')
    T 'an unsigned DLL added to read certificates: a WARNING (it loads into every program that reads one)' ($w.M -ceq 'odd') $w.Text

    # A false answer makes other answers worthless.
    $tTwo = TSet $tVid $tPe $tNt 'DbgUiContinue'; [void]$tTwo.Add(@{ View = '64'; Area = $tVid; Name = '{11111111-2222-3333-4444-555555555555}'; Dll = $tOff; Func = 'VBASIPVerify'; List = $false })
    $w = TRun $tTwo
    T 'beside a replaced judge, an added "validly signed" DLL is not believed: both raised' ($w.M -ceq 'hit,odd' -and $w.Text -cmatch 'cannot be relied on') $w.Text

    # The altered file.
    $w = TRun (TClean) @{ Program = @{ Own = 'Valid'; Altered = 'Valid'; Error = '' }; Script = (TGood).Script }
    T 'every entry is clean and Windows accepts an altered program: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch '(?m)^\[CRITICAL\] Windows accepts a program that was altered' -and $w.Text -cnotmatch '(?m)^\[OK\]') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = @{ Own = 'Valid'; Altered = 'Valid'; Error = '' } }
    T 'the same for a script alone: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'accepts a PowerShell script') $w.Text
    $w = TRun (TClean) @{ Program = @{ Own = 'NotSupportedFileFormat'; Altered = 'NotSupportedFileFormat'; Error = '' }; Script = (TGood).Script }
    T 'Windows refuses its own file (measured with FinalPolicy removed): a WARNING, and that the DLLs were not asked about is a gap' ($w.M -ceq 'odd,gap' -and $w.Text -cmatch 'its own file reads "NotSupportedFileFormat"' -and $w.Text -cmatch 'whether the DLLs that judge signatures are Windows'' own files') $w.Text
    $w = TRun (TClean) @{ Program = @{ Own = 'Valid'; Altered = 'UnknownError'; Error = '' }; Script = (TGood).Script }
    T 'an altered program reads as something else: a WARNING' ($w.M -ceq 'odd,gap') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = @{ Own = 'NotSigned'; Altered = 'HashMismatch'; Error = '' } }
    T 'a real script reads NotSigned (measured with the Signature step replaced): a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TRun (TClean) @{ Program = @{ Own = 'Valid'; Altered = ''; Error = 'disk full' }; Script = (TGood).Script }
    T 'the test could not be made: a gap with the reason, no [OK]' ($w.M -ceq 'gap' -and $w.Text -cmatch 'disk full' -and $w.Text -cnotmatch '(?m)^\[OK\]') $w.Text
    $w = TRun (TClean) @{ Program = $null; Script = (TGood).Script }
    T 'no program to test with: a gap' ($w.M -ceq 'gap') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = $null }
    T 'no signed script on this PC: said, and the [OK] claims a program only' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] No signed Windows script' -and $w.Text -cmatch 'an altered copy of a program\.') $w.Text

    # Missing and unread.
    $tGone = New-Object System.Collections.ArrayList; foreach ($en in (TClean)) { if (-not ($en.View -ceq '64' -and $en.Area -ceq 'Providers\Trust\FinalPolicy' -and $en.Name -ceq $tGen)) { [void]$tGone.Add($en) } }
    $w = TRun $tGone
    T 'the final-answer entry removed: a WARNING that names it' ($w.M -ceq 'odd' -and $w.Text -cmatch '1 of the entries Windows needs .* missing, .* for 64-bit programs.*finalpolicy\|\{00aac56b') $w.Text
    foreach ($nd in $script:Needed) { if (-not $tKnown.ContainsKey($nd)) { T ('a needed entry is on the table: ' + $nd) $false '' } }
    T 'every needed entry is on the measured table, each once (17)' (@($script:Needed | Sort-Object -Unique).Count -eq 17 -and @($script:Needed).Count -eq 17 -and @($script:Needed | Where-Object { -not $tKnown.ContainsKey($_) }).Count -eq 0) ([string]@($script:Needed).Count)
    $w = TRun (TClean @('64'))
    T 'the whole 32-bit view empty: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch '17 of the entries') $w.Text
    $w = TRun $tGone (TGood) @('64: Providers\Trust\FinalPolicy (SecurityException)')
    T 'a key that could not be read: a gap that names it, not "missing"' ($w.M -ceq 'gap' -and $w.Text -cmatch 'FinalPolicy \(SecurityException\)' -and $w.Text -cnotmatch 'are missing for') $w.Text
    $w = TRun (New-Object System.Collections.ArrayList) (TGood) @() @()
    T 'nothing was found at all: a gap, never [OK]' ($w.M -ceq 'gap') $w.Text
    $w = TRun (TSet $tVid $tPe $tNt 'DbgUiContinue') (TGood) @('32on64: OID (SecurityException)')
    T 'a hit and a gap are both raised' ($w.M -ceq 'hit,gap') $w.Text

    # The DLLs the clean entries name.
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'none' $false ''
    $w = TRun $tc
    T 'pwrshsip.dll replaced on the disk under clean entries: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch '(?m)^\[CRITICAL\] c:\\windows\\system32\\pwrshsip\.dll helps to judge') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false 'CN=Other, O=Other'
    $w = TRun $tc; T 'the same signed by another company: CRITICAL with the signer' ($w.M -ceq 'hit' -and $w.Text -cmatch 'signed by CN=Other') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false
    $w = TRun $tc; T 'the same, says Microsoft, not marked as Windows'' own: a WARNING' ($w.M -ceq 'odd') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'unread' $null ''
    $w = TRun $tc; T 'the same, not readable: a gap' ($w.M -ceq 'gap') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $null
    $w = TRun $tc; T 'the same, Windows does not say whose it is: a gap' ($w.M -ceq 'gap') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\microsoft.net\framework64\v2.0.50727\mscorsec.dll'] = TFile 'unread' $null '' $false
    $w = TRun $tc; T 'a DLL Windows names that is not installed: [INFO]' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] DLLs Windows names there that are not on this PC.*mscorsec\.dll') $w.Text
    $tc = TClean

    # Many at once: nothing is dropped.
    $tMany = TClean; foreach ($en in $tMany) { if ($en.Area -cmatch 'CryptSIPDll') { $en.Dll = $tNt; $en.Func = 'DbgUiContinue' } }
    $w = TRun $tMany; $tN = @($tMany | Where-Object { $_.Area -cmatch 'CryptSIPDll' }).Count
    T 'planted: every SIP entry replaced: each one is named' (@($w.Lines | Where-Object { $_ -cmatch 'CryptSIPDll.*\\\{' }).Count -eq $tN -and $w.M -ceq 'hit') ("$tN " + @($w.Lines).Count)

    # Small parts.
    $tb = New-Object byte[] 4096; $tb[0] = 0x4D; $tb[1] = 0x5A; $tb[60] = 128; $tb[152] = 0x0B; $tb[153] = 0x02
    T 'a program with no signature of its own has no offset' ((Get-SignatureOffset $tb) -eq 0) ''
    [BitConverter]::GetBytes([int]3000).CopyTo($tb, 296); [BitConverter]::GetBytes([int]500).CopyTo($tb, 300)
    T 'the offset of a 64-bit program''s signature' ((Get-SignatureOffset $tb) -eq 3000) ([string](Get-SignatureOffset $tb))
    $tb[153] = 0x01; [BitConverter]::GetBytes([int]2000).CopyTo($tb, 280); [BitConverter]::GetBytes([int]500).CopyTo($tb, 284)
    T 'and of a 32-bit one' ((Get-SignatureOffset $tb) -eq 2000) ([string](Get-SignatureOffset $tb))
    T 'bytes that are no program have no offset' ((Get-SignatureOffset (New-Object byte[] 600)) -eq 0 -and (Get-SignatureOffset (New-Object byte[] 4)) -eq 0) ''
    $script:DriveKindProbe = { param($l) if ($l -ceq 'Z') { 'Network' } else { 'Fixed' } }
    T 'a mapped drive and a share are not opened, a local path may be' ((Test-LocalFilePath 'C:\a\b.dll') -and -not (Test-LocalFilePath 'Z:\a\b.dll') -and -not (Test-LocalFilePath '\\h\s\b.dll')) ''
    $script:DriveKindProbe = $null

    # What the registry holds -> entries. A pretend registry: path -> values.
    function TReg {
        param($Ent, [string]$View)
        $h = @{}
        foreach ($en in $Ent) {
            if ($en.View -cne $View) { continue }
            $pa = $en.Area + '\' + $en.Name
            if ($en.List) { if (-not $h.ContainsKey($pa)) { $h[$pa] = @{ Dll = @{ Kind = 'MultiString'; Data = [string[]]@() } } }; $h[$pa].Dll.Data = [string[]](@($h[$pa].Dll.Data) + $en.Dll); continue }
            if ($en.Area -ceq 'Providers\Trust\Usages') {
                $p3 = $en.Func.Split('/'); $h[$pa] = @{ DefaultId = @{ Kind = 'String'; Data = $p3[2] } }
                if ($en.Dll) { $h[$pa]['$DLL'] = @{ Kind = 'String'; Data = $en.Dll }; $h[$pa]['CallbackAllocFunction'] = @{ Kind = 'String'; Data = $p3[0] }; $h[$pa]['CallbackFreeFunction'] = @{ Kind = 'String'; Data = $p3[1] } }
            } elseif ($en.Area -cmatch '\AProviders') { $h[$pa] = @{ '$DLL' = @{ Kind = 'String'; Data = $en.Dll }; '$Function' = @{ Kind = 'String'; Data = $en.Func } } }
            else { $h[$pa] = @{ Dll = @{ Kind = 'String'; Data = $en.Dll }; FuncName = @{ Kind = 'String'; Data = $en.Func } } }
        }
        # Keys a clean Windows has that name no judge.
        $h['OID\EncodingType 0\CertDllCreateCertificateChainEngine\Config\Default'] = @{ WeakMd5ThirdPartyFlags = @{ Kind = 'DWord'; Data = 1 } }
        $h['OID\EncodingType 0\CryptDllFindLocalizedName\LocalizedNames'] = @{ EKCA = @{ Kind = 'String'; Data = '@%SystemRoot%\System32\CertCA.dll,-305' } }
        return $h
    }
    function THive {
        param($Values, [string]$Broken = '')
        $kids = @{}; foreach ($pa in @($Values.Keys)) { $up = ''; foreach ($bit in $pa.Split('\')) { if (-not $kids.ContainsKey($up)) { $kids[$up] = @{} }; $kids[$up][$bit] = 1; $up = $(if ($up) { $up + '\' + $bit } else { $bit }) } }
        $hv = New-Object PSObject -Property @{ V = $Values; C = $kids; B = $Broken }
        $hv | Add-Member ScriptMethod OpenSubKey {
            param($Full)
            $pa = ([string]$Full).Substring('SOFTWARE\Microsoft\Cryptography\'.Length)
            if ($this.B -and $pa -ceq $this.B -and $script:tNoOpen) { return $null }
            if ($this.B -and $pa -ceq $this.B) { throw (New-Object Security.SecurityException 'no') }
            $k = New-Object PSObject -Property @{ Vals = $(if ($this.V.ContainsKey($pa)) { $this.V[$pa] } else { @{} }); Kids = $(if ($this.C.ContainsKey($pa)) { @($this.C[$pa].Keys) } else { @() }) }
            $k | Add-Member ScriptMethod GetSubKeyNames { return $this.Kids }
            $k | Add-Member ScriptMethod GetValueNames { return @(foreach ($x in $this.Vals.GetEnumerator()) { [string]$x.Key }) }
            $k | Add-Member ScriptMethod GetValueKind { param($n) if ($null -eq $this.Vals[$n]) { throw (New-Object IO.IOException 'no') }; return $this.Vals[$n].Kind }
            $k | Add-Member ScriptMethod GetValue { param($n, $d, $o) $script:tOption = [string]$o; return ,$this.Vals[$n].Data }
            $k | Add-Member ScriptMethod Close { }
            return $k
        }
        return $hv
    }
    # The whole way: registry -> entries -> verdict. Each key is read by itself,
    # so the clean ones are read once, and a changed one alone.
    $script:tRead = $null
    function TWhole {
        param([string]$Key = '', $Values = $null, [string]$Broken = '')
        $un = New-Object System.Collections.ArrayList
        if ($null -eq $script:tRead) {
            $script:tRead = New-Object System.Collections.ArrayList; $base = TClean
            foreach ($vw in '64', '32on64') { Read-Registrations $vw (THive (TReg $base $vw)) $script:tRead $un }
        }
        $in = New-Object System.Collections.ArrayList; $gone = 0
        $drop = $(if ($Key) { $Key } else { $Broken })
        foreach ($en in $script:tRead) { if ($drop -and $en.View -ceq '64' -and ($en.Area + '\' + $en.Name) -ceq $drop) { $gone++ } else { [void]$in.Add($en) } }
        if ($drop -and $null -eq $Values -and -not $gone) { throw "no $drop" }
        if ($Values) { Read-Registrations '64' (THive @{ $Key = $Values }) $in $un }
        if ($Broken) { Read-Registrations '64' (THive @{ $Broken = @{} } $Broken) $in $un }
        $w = TRun $in (TGood) $un; $w.N = $in.Count; return $w
    }
    function TS { param([string]$d, [string]$k = 'String') return @{ Kind = $k; Data = $d } }
    function TL { param([string[]]$d) return @{ Kind = 'MultiString'; Data = $d } }
    $tFull = (TClean).Count; $w = TWhole
    T 'a clean registry, read key by key: [OK], and every entry is read' ($w.M -ceq '' -and $w.N -eq $tFull -and $w.Text -cmatch '\A\[OK\] [^\n]*\z') ("$($w.N) " + $w.Text)
    $tFp = 'Providers\Trust\FinalPolicy\' + $tGen; $tVp = $tVid + '\' + $tPe; $tVm = $tVid + '\{000C10F1-0000-0000-C000-000000000046}'; $tMsi = 'C:\Windows\System32\msisip.dll'
    $w = TWhole $tFp @{ '$DLL' = (TS 'C:\ProgramData\evil.dll'); '$Function' = (TS 'SoftpubAuthenticode'); 'Dll' = (TS 'WINTRUST.DLL') }
    T 'a decoy Dll beside the real $DLL: CRITICAL with the real one' ($w.M -ceq 'hit' -and $w.Text -cmatch 'it asks "C:\\ProgramData\\evil\.dll ! SoftpubAuthenticode"') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS 'CryptSIPGetCaps'); '$Function' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a decoy $Function beside the real FuncName: CRITICAL with the real one' ($w.M -ceq 'hit' -and $w.Text -cmatch '! CryptSIPGetCaps') $w.Text
    $w = TWhole $tVm @{ 'Dll' = (TS $tMsi); 'FuncName' = (TS 'DllCanUnloadNow'); '$Function' = (TS 'MsiSIPVerifyIndirectData') }
    T 'the same for installers, whose judge no altered file tests: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData'); '$DLL' = (TS 'x.dll') }
    T 'a clean entry with a value Windows does not keep there: a WARNING that names it' ($w.M -ceq 'odd' -and $w.Text -cmatch 'a value "\$DLL"') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData'); 'CryptFlags' = @{ Kind = 'DWord'; Data = 1 } }
    T 'a clean entry with CryptFlags (ask this one first): a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'CryptFlags') $w.Text
    $w = TWhole $tFp @{ 'Dll' = (TS 'WINTRUST.DLL'); '$Function' = (TS 'SoftpubAuthenticode') }
    T 'only the decoy is there: CRITICAL, the entry names no DLL' ($w.M -ceq 'hit') $w.Text
    $script:tDisk['c:\program files\x\any.dll'] = TFile 'valid' $false 'CN=Some Vendor, O=Some Vendor'
    $w = TWhole $tVm @{ 'Dll' = (TL @('C:\Program Files\X\any.dll', 'C:\Program Files\X\any.dll')); 'FuncName' = (TS 'MsiSIPVerifyIndirectData') }
    T 'an entry kept as a list of two strings is no list: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'any\.dll') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TL @('C:\Program Files\X\any.dll', 'WINTRUST.DLL')); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'the same with the real DLL second: CRITICAL' ($w.M -cmatch '\Ahit') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TL @('WINTRUST.DLL')); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'the right name in the wrong kind of value: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'kind MultiString') $w.Text
    $w = TWhole $tVp @{ 'Dll' = @{ Kind = 'Binary'; Data = [byte[]]@(67, 0, 58, 0) }; 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a binary value: one CRITICAL line, not one a byte' ($w.M -ceq 'hit' -and @($w.Lines | Where-Object { $_ -cmatch '^\[CRITICAL\]' }).Count -eq 1 -and $w.Text -cmatch 'of the kind Binary') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS 'C:\Windows\System32\wintrust.dll' 'ExpandString'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a value of the kind that may hold a variable, and holds none: clean' ($w.M -ceq '') $w.Text
    $w = TWhole 'Providers\Trust\Usages\1.3.6.1.5.5.7.3.3' @{ 'DefaultId' = (TS '{00aac56b-cd44-11d0-8cc2-00c04fc295ee}') }
    T 'an identifier in small letters is the same identifier: clean' ($w.M -ceq '') $w.Text
    $w = TWhole $tVp @{ '' = (TS 'x'); 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a key''s unnamed default value is not read by Windows: clean' ($w.M -ceq '') $w.Text
    foreach ($q in @{ 'Dll' = (TS ''); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }, @{ 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }) { $w = TWhole $tVp $q; T 'the judge of programs emptied: CRITICAL, and the line says what belongs there' ($w.M -ceq 'hit' -and $w.Text -cmatch 'where a clean Windows asks "C:\\Windows\\System32\\wintrust\.dll ! CryptSIPVerifyIndirectData"|where a clean Windows asks "wintrust\.dll ! CryptSIPVerifyIndirectData"') $w.Text }
    # Text Windows stops reading before its end.
    $tRv = 'OID\EncodingType 1\CertDllVerifyRevocation\DEFAULT'; $tCn = 'C:\Windows\System32\cryptnet.dll'; $tNul = [string][char]0
    $w = TWhole $tRv @{ 'Dll' = (TL @('', $tCn)) }
    T 'an empty text before Windows'' own DLL ends the revocation list: a WARNING, the entry is missing' ($w.M -ceq 'odd' -and $w.Text -cmatch 'after the end of its list' -and $w.Text -cmatch '1 of the entries Windows needs .*certdllverifyrevocation') $w.Text
    $script:tDisk['c:\program files\validator\rev.dll'] = TFile 'valid' $false 'CN=Validator Ltd, O=Validator Ltd'
    $w = TWhole $tRv @{ 'Dll' = (TL @('C:\Program Files\Validator\rev.dll', '', $tCn)) }
    T 'the same after a product''s DLL: a WARNING, the entry is missing' ($w.M -ceq 'odd' -and $w.Text -cmatch '1 of the entries Windows needs .*certdllverifyrevocation') $w.Text
    $w = TWhole $tRv @{ 'Dll' = (TL @($tCn, '', '')) }
    T 'empty texts at the end of the list change nothing: clean' ($w.M -ceq '') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ 'Dll' = (TS $tNt); 'FuncName' = (TS ('DbgUiContinue' + $tNul + 'VerifyIndirectData')) }
    T 'a function name that ends early, with a harmless tail: a WARNING about what Windows calls' ($w.M -ceq 'odd' -and $w.Text -cmatch '! DbgUiContinue"; it uses a function.*hidden end') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ ('n' * 300) = (TS 'x'); 'Dll' = (TS $tNt); 'FuncName' = (TS ('DbgUiContinue' + $tNul + 'VerifyIndirectData')) }
    T 'a long value name does not push that out of the line' ($w.M -ceq 'odd' -and $w.Text -cmatch 'hidden end') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS ('WINTRUST.DLL' + $tNul + 'x')); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a DLL name with something after its end: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'hidden end') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS ('CryptSIPGetCaps' + $tNul + 'CryptSIPVerifyIndirectData')) }
    T 'the same on an entry of Windows with another function in front: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'it asks "WINTRUST\.DLL ! CryptSIPGetCaps"') $w.Text
    $w = TWhole $tVp @{ 'Dll' = (TS ('WINTRUST.DLL' + $tNul)); 'FuncName' = (TS ('CryptSIPVerifyIndirectData' + $tNul + $tNul)) }
    T 'NULs at the very end are a sloppy installer: clean' ($w.M -ceq '') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ 'Dll' = (TS ($tNt + "`n")); 'FuncName' = (TS 'VerifyIndirectData') }
    T 'a line break in a DLL name: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ 'Dll' = (TS $tNt); 'FuncName' = (TS "DbgUiContinue`tVerifyIndirectData") }
    T 'a tab in a function name: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'control character in its function') $w.Text
    $w = TWhole 'OID\EncodingType 1\CertDllOpenStoreProv\DEFAULT' @{ 'Dll' = (TL @()) }
    T 'an empty list Windows does not need names nobody: clean' ($w.M -ceq '') $w.Text
    # The check for withdrawn certificates: a list.
    $tRv = 'OID\EncodingType 1\CertDllVerifyRevocation\DEFAULT'; $tCn = 'C:\Windows\System32\cryptnet.dll'
    $script:tDisk['c:\program files\validator\rev.dll'] = TFile 'valid' $false 'CN=Validator Ltd, O=Validator Ltd'
    $w = TWhole $tRv @{ 'Dll' = (TL @('C:\Program Files\Validator\rev.dll', $tCn)) }
    T 'a product beside Windows'' own in the revocation list: [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'by CN=Validator Ltd\) x1') $w.Text
    $w = TWhole $tRv @{ 'Dll' = (TL @('C:\Program Files\Validator\rev.dll')) }
    T 'a product INSTEAD of it: a WARNING, not CRITICAL' ($w.M -ceq 'odd' -and $w.Text -cmatch 'certdllverifyrevocation\|default') $w.Text
    $w = TWhole $tRv @{ 'Dll' = (TL @()) }
    T 'the revocation list emptied: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'withdrawn certificate') $w.Text
    $w = TWhole $tRv
    T 'the revocation list deleted: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TWhole ($tVid + '\DEFAULT') @{ 'Dll' = (TL @('C:\Program Files\Validator\rev.dll')) }
    T 'a list for a step where a clean Windows has none: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'keeps no list') $w.Text
    $w = TWhole ($tVid + '\{DE351A43-8E59-11D0-8C47-00C04FC295EE}')
    T 'the judge of catalogs removed: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'de351a43') $w.Text
    $w = TWhole ($tVid + '\{06C9E010-38CE-11D4-A2A3-00104BD35090}')
    T 'another entry removed: [INFO] that names it, and the [OK] claims less' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] 1 entries .*06c9e010' -and $w.Text -cmatch '(?m)^\[OK\] No entry of Windows') $w.Text
    $w = TWhole '' $null ($tVid + '\' + $tPe)
    T 'a key that does not open, read live: a gap that names it and the reason' ($w.M -ceq 'gap' -and $w.Text -cmatch 'C689AAB8.*\(SecurityException\)') $w.Text
    $script:tNoOpen = $true; $w = TWhole '' $null ($tVid + '\' + $tPe); $script:tNoOpen = $false
    T 'a key that is listed and answers with nothing: a gap that names it' ($w.M -ceq 'gap' -and $w.Text -cmatch 'C689AAB8.*does not open') $w.Text
    T 'variables are read as they are written, not filled in' ($script:tOption -ceq 'DoNotExpandEnvironmentNames') $script:tOption
    $w = TWhole $tRv @{ 'Dll' = (TS $tCn) }
    T 'the revocation list kept as one string: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'of the kind String') $w.Text
    # A value named like a part of a PowerShell dictionary.
    foreach ($q in 'Keys', 'Values', 'Count', 'GetEnumerator') {
        $w = TWhole $tVp @{ 'Dll' = (TS $tNt); 'FuncName' = (TS 'DbgUiContinue'); $q = (TS 'x') }
        T ('a value named ' + $q + ' beside a changed judge does not hide it: CRITICAL') ($w.M -ceq 'hit') $w.Text
        $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ 'Dll' = (TS 'C:\ProgramData\evil.dll'); 'FuncName' = (TS 'V'); $q = (TS 'x') }
        T ('nor beside an added one (' + $q + '): a WARNING') ($w.M -ceq 'odd' -and $w.Text -cmatch 'evil\.dll') $w.Text
    }
    # The option that puts code before Windows' own.
    $tFl = @{ Kind = 'DWord'; Data = 1 }; $tVend = @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V'); 'CryptFlags' = $tFl }
    $w = TWhole 'OID\EncodingType 1\CryptDllVerifyEncodedSignature\1.2.643.7.1.1.3.2' $tVend
    T 'a product first in line for its own kind of signature: [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'Validator Ltd') $w.Text
    foreach ($q in '2.5.29.37', '2.5.29.19', '1.3.101.112', '2.23.140.1.1') {
        $w = TWhole ('OID\EncodingType 1\CryptDllDecodeObjectEx\' + $q) $tVend
        T ('a product first in line for ' + $q + ', which Windows reads itself: a WARNING') ($w.M -ceq 'odd') $w.Text
    }
    $w = TWhole ('OID\EncodingType 1\CryptDllFormatObject\1.3.6.1.5.5.7.1.3') $tVend
    T 'or to show a standard kind of data: a WARNING that names the option' ($w.M -ceq 'odd' -and $w.Text -cmatch 'CryptFlags') $w.Text
    $w = TWhole 'OID\EncodingType 1\CryptDllVerifyEncodedSignature\1.2.643.7.1.1.3.2' @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V'); 'CryptFlags' = (TS '1') }
    T 'the option as text, which Windows does not write: a WARNING' ($w.M -ceq 'odd') $w.Text
    # New entries that decide what is trusted.
    $tVs = 'OID\EncodingType 1\CryptDllVerifyEncodedSignature'; $tSha = '1.2.840.113549.1.1.11'
    $script:tDisk[('c:\windows\system32\ntdll.dll')] = TFile
    $w = TWhole ($tVs + '\' + $tSha) @{ 'Dll' = (TS $tNt); 'FuncName' = (TS 'DbgUiContinue') }
    T 'the check of an RSA signature handed to ntdll: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'CryptDllVerifyEncodedSignature') $w.Text
    $w = TWhole ($tVs + '\' + $tSha) @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V') }
    T 'the same handed to a signed DLL of anyone: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'which Windows may judge itself') $w.Text
    $w = TWhole ($tVs + '\1.2.643.7.1.1.3.2') @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V') }
    T 'a product''s own kind of signature (another country''s standard): [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'Validator Ltd') $w.Text
    $w = TWhole 'OID\EncodingType 0\CertDllVerifyCertificateChainPolicy\#2' @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V') }
    T 'a rule for program certificates handed to a product: a WARNING' ($w.M -ceq 'odd') $w.Text
    foreach ($q in @(@('wintrust.dll', 'CryptSIPGetCaps', $tVid), @('appxsip.dll', 'DllCanUnloadNow', $tVid), @('msisip.dll', 'DllCanUnloadNow', 'OID\EncodingType 0\CryptSIPDllIsMyFileType2'), @('newsip.dll', 'DllCanUnloadNow', $tVid), @('wintrust.dll', 'SoftpubCleanup', 'Providers\Trust\FinalPolicy'))) {
        $w = TRun (TAdd ('C:\Windows\System32\' + $q[0]) $q[1] $q[2])
        T ('a new entry that borrows ' + $q[0] + ' ! ' + $q[1] + ': a WARNING') ($w.M -ceq 'odd') $w.Text
    }
    $tProv = TClean; foreach ($q in @(@('Initialization', 'SoftpubInitialize'), @('FinalPolicy', 'SoftpubAuthenticode'), @('Signature', 'SoftpubLoadSignature'))) { [void]$tProv.Add(@{ View = '64'; Area = ('Providers\Trust\' + $q[0]); Name = '{11111111-2222-3333-4444-555555555555}'; Dll = 'WINTRUST.DLL'; Func = $q[1]; List = $false; Extra = '' }) }
    $w = TRun $tProv
    T 'a new rule made of wintrust.dll''s own functions, each in its step: [INFO] that names them' ($w.M -ceq '' -and $w.Text -cmatch 'WINTRUST\.DLL ! SoftpubLoadSignature') $w.Text
    $w = TRun (TAdd 'C:\Windows\System32\appxsip.dll' 'NewAppSipVerifyIndirectData')
    T 'a function named for its step that the table does not know: [INFO]' ($w.M -ceq '') $w.Text
    $w = TRun (TAdd 'WINTRUST.DLL' 'WVTAsn1NewThingDecode' 'OID\EncodingType 1\CryptDllDecodeObject' '#2099')
    T 'a reader of Windows'' own for a newer kind of data: [INFO]' ($w.M -ceq '') $w.Text
    $w = TRun (TAdd $tNt 'DbgUiContinue' 'OID\EncodingType 1\CryptDllDecodeObject' '1.3.6.1.4.1.311.2.1.99')
    T 'ntdll to read one of Microsoft''s own kinds of data: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TRun (TAdd 'C:\Windows\System32\appxsip.dll' 'AppxSipSomethingElse')
    T 'a function of a DLL the table knows, neither in it nor named for the step: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ '$DLL' = (TS 'C:\ProgramData\evil.dll') }
    T 'a new key with only the other family''s name in it is still said' ($w.M -ceq 'odd' -and $w.Text -cmatch 'a value "\$DLL"') $w.Text
    $w = TWhole ($tVid + '\{11111111-2222-3333-4444-555555555555}') @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = @{ Kind = 'DWord'; Data = 1 } }
    T 'a product''s entry whose function is a number: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'its function as a value of the kind DWord') $w.Text
    # Where an added DLL lies.
    foreach ($q in 'C:\Tools\a.dll', 'C:\PROGRA~3\x\a.dll', 'C:\Windows\Tracing\a.dll', 'C:\Windows\System32\Tasks\a.dll', 'C:\Windows\System32\spool\drivers\color\a.dll', 'C:\Program Files\..\Tools\a.dll', 'C:\Program FilesX\a.dll', 'C:\Program Files\VENDO~1\a.dll', 'C:\Program Files\Vendor \a.dll', 'C:\Program Files\Vendor.\a.dll', 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\Temporary ASP.NET Files\root\a.dll', ('C:\Program' + [char]0xAD + ' Files\V\a.dll'), 'C:\Users\Public\a.dll') {
        $null = TClean; $script:tDisk[(Get-DllRef $q '64' $tWin).Path] = TFile 'valid' $false 'CN=V, O=V'
        $w = TRun (TAdd $q 'V'); T ('an added signed DLL at ' + (ConvertTo-PrintableText $q) + ': a WARNING') ($w.M -ceq 'odd' -and $w.Text -cmatch 'not in Program Files') $w.Text
    }
    foreach ($q in @('%ProgramFiles%\Vendor\sip.dll', 'C:\Program Files\\Vendor\sip.dll', 'C:\Windows\Microsoft.NET\FrameworkArm64\v4.0.30319\x.dll', ('C:\Program Files\Gl' + [char]0xFC + 'ck\SIP.dll'), 'C:\Program Files (x86)\Vendor\sip.dll', '%CommonProgramFiles%\Vendor\sip.dll')) {
        $null = TClean; $script:tDisk[(Get-DllRef $q '64' $tWin).Path] = TFile 'valid' $false 'CN=V, O=V'
        $w = TRun (TAdd $q 'V'); T ('an added signed DLL in Program Files, written ' + (ConvertTo-PrintableText $q) + ': [INFO]') ($w.M -ceq '') $w.Text
    }
    T '%ProgramFiles% is the 32-bit folder for a 32-bit program' ((Get-DllRef '%ProgramFiles%\a\b.dll' '32on64' $tWin).Path -ceq 'c:\program files (x86)\a\b.dll') ''
    $script:tDisk['c:\program files\linked\a.dll'] = @{ Place = 'link'; There = $null; State = 'unread'; Os = $null; Signer = '' }
    $w = TRun (TAdd 'C:\Program Files\Linked\a.dll' 'V')
    T 'an added DLL reached through a link: a WARNING, and it was not followed' ($w.M -ceq 'odd' -and $w.Text -cmatch 'through a link') $w.Text
    # A folder dropped from an entry; another DLL of another Windows version.
    $w = TRun (TSet $tVid $tPs 'pwrshsip.dll' 'PsVerifyHash')
    T 'PowerShell''s judge named without its folder: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'without a folder') $w.Text
    $w = TRun (TSet $tVid $tPs 'pwrshsip.dll' 'PsVerifyHash' '32on64')
    T 'the same for 32-bit programs: it prints their folder' ($w.M -ceq 'odd' -and $w.Text -cmatch 'not "C:\\Windows\\SysWOW64\\pwrshsip\.dll ! PsVerifyHash"') $w.Text
    $w = TRun (TSet $tVid $tPs 'C:\Windows\System32\pwrshsip.dll' 'DllCanUnloadNow')
    T 'a function every DLL has, in PowerShell''s judge: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $w = TRun (TSet $tVid $tPs 'C:\Windows\System32\pwrshsip.dll' 'PsIsMyFileType')
    T 'a function made for another step: CRITICAL' ($w.M -ceq 'hit' -and $w.Text -cmatch 'not made for this step') $w.Text
    $tCor = '{31D1ADC1-D329-11D1-8ED8-0080C76516C6}'
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' $tCor 'C:\Windows\System32\mscorsec.dll' 'CORPolicyEE')
    T 'an entry that is no judge of files names a DLL that is not there: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'which is not there') $w.Text
    $script:tDisk['c:\windows\system32\shdocvw.dll'] = TFile 'unread' $null ''
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' '{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}' 'C:\Windows\System32\shdocvw.dll' 'CORLockDownProvider')
    T 'or one that could not be read: a gap' ($w.M -ceq 'gap') $w.Text
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' $tCor 'C:\Windows\System32\other.dll' 'CORPolicyEE') @{ Program = $null; Script = (TGood).Script }
    T 'or one nobody can vouch for: a gap, no CRITICAL' ($w.M -ceq 'gap' -and $w.Text -cmatch 'could not be tested') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = (TGood).Script; Left = 'C:\T\dz_sigtest_x.tmp' }
    T 'a test copy that could not be deleted is said' ($w.Text -cmatch 'dz_sigtest_x\.tmp') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = @{ Own = 'Valid'; Altered = ''; Error = 'held' } }
    T 'the script test failed: a gap, not "no script"' ($w.M -ceq 'gap' -and $w.Text -cmatch 'held') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'strange' $true
    $w = TRun $tc; T 'a judge DLL whose signature makes no sense: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tEx = New-Object Exception 'a', (New-Object InvalidOperationException 'b', (New-Object UnauthorizedAccessException 'c'))
    T 'a reason is the innermost one' ((Get-Reason $tEx) -ceq 'UnauthorizedAccessException') (Get-Reason $tEx)

    # A changed entry stays CRITICAL wherever its DLL lies, and the DLLs of
    # Windows are looked at beside an entry that is only odd.
    $tFa = @{ A = 'Providers\Trust\FinalPolicy'; N = '{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}' }
    foreach ($q in 'C:\ProgramData\evil.dll', 'C:\Users\Public\evil.dll', 'C:\Windows\Temp\evil.dll', '\\host\share\x.dll') {
        $tc = TSet $tFa.A $tFa.N $q 'CORLockDownProvider'; $script:tDisk[(ConvertTo-PlainLower $q)] = TFile 'none' $false ''
        if ($q -cmatch '\A\\') { $script:tDisk.Remove((ConvertTo-PlainLower $q)) }
        $w = TRun $tc; T ('an entry that judges no files, pointed at an unsigned ' + $q + ': CRITICAL') ($w.M -ceq 'hit') $w.Text
    }
    $tc = TSet $tFa.A $tFa.N 'C:\ProgramData\other.dll' 'CORLockDownProvider'; $script:tDisk['c:\programdata\other.dll'] = TFile
    $w = TRun $tc; T 'the same with a genuine Windows DLL in an open folder: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tc = TSet $tFa.A $tFa.N 'C:\Windows\System32\other.dll' 'CORLockDownProvider'; $script:tDisk['c:\windows\system32\other.dll'] = TFile; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'none' $false ''
    $w = TRun $tc; T 'an odd entry does not stop the look at the DLLs: both raised' ($w.M -ceq 'hit,odd' -and $w.Text -cmatch 'pwrshsip\.dll helps to judge') $w.Text
    $tc = TSet 'Providers\Trust\FinalPolicy' '{A7F4C378-21BE-494e-BA0F-BB12C5D208C5}' 'C:\Windows\Microsoft.NET\FrameworkArm64\v4.0.30319\mscorsecimpl.dll' 'CORPolicyEE'; $script:tDisk['c:\windows\microsoft.net\frameworkarm64\v4.0.30319\mscorsecimpl.dll'] = TFile
    $w = TRun $tc; T 'the .NET folder of an ARM64 Windows: clean' ($w.M -ceq '') $w.Text
    $tc = TSet 'Providers\Trust\FinalPolicy' '{A7F4C378-21BE-494e-BA0F-BB12C5D208C5}' 'C:\Windows\Microsoft.NET\Framework64\v4.0.30319\mscorsecimpl.dll' 'CORPolicyEE' '32on64'
    $w = TRun $tc; T 'the 64-bit .NET folder for 32-bit programs: a WARNING with the full expected path' ($w.M -ceq 'odd' -and $w.Text -cmatch 'not "C:\\Windows\\Microsoft\.NET\\Framework\\v4\.0\.30319\\mscorsecimpl\.dll ! CORPolicyEE"') $w.Text
    # Named through a variable.
    foreach ($q in '%windir%\System32\msisip.dll', '%SystemRoot%\System32\msisip.dll') {
        $w = TRun (TSet $tVid '{000C10F1-0000-0000-C000-000000000046}' $q 'MsiSIPVerifyIndirectData')
        T ('the judge of installers named ' + $q + ': a WARNING') ($w.M -ceq 'odd' -and $w.Text -cmatch 'can be set to another folder') $w.Text
    }
    foreach ($q in 'C:\Program Files\X\%PROCESSOR_ARCHITECTURE%\judge.dll', '%FOO%\judge.dll') {
        $w = TRun (TAdd $q 'V'); T ('an added DLL at ' + $q + ': a WARNING, not "nothing is loaded"') ($w.M -ceq 'odd' -and $w.Text -cnotmatch 'nothing is loaded') $w.Text
    }
    $w = TRun (TAdd 'C:\Program Files\%x%\rev.dll' '' 'OID\EncodingType 1\CertDllVerifyRevocation' 'DEFAULT' $true)
    T 'the same in the revocation list: a WARNING that says why' ($w.M -ceq 'odd' -and $w.Text -cmatch 'holds a variable') $w.Text
    foreach ($q in 'C:\Program Files\X\judge', 'C:\Program Files\X\judge.', 'C:\Program Files\X\judge.dll ') {
        $w = TRun (TAdd $q 'V'); T ('an added DLL without a plain ending, "' + $q + '": a WARNING') ($w.M -ceq 'odd' -and $w.Text -cmatch 'no ending such as') $w.Text
    }
    # The known attack on a step that judges no ordinary file.
    foreach ($q in '{D41E4F1F-A407-11D1-8BC9-00C04FA30A41}', '{7801EBD0-CF4B-11D0-851F-0060979387EA}', '{A7F4C378-21BE-494e-BA0F-BB12C5D208C5}') {
        $w = TRun (TSet 'Providers\Trust\FinalPolicy' $q $tNt 'DbgUiContinue'); T ('FinalPolicy ' + $q + ' -> ntdll!DbgUiContinue: CRITICAL') ($w.M -ceq 'hit' -and $w.Text -cmatch 'another DLL and another function') $w.Text
    }
    # What could not be read excuses only itself.
    $tRvK = 'OID\EncodingType 1\CertDllVerifyRevocation\DEFAULT'
    $tc = New-Object System.Collections.ArrayList; foreach ($en in (TClean)) { if (-not ($en.View -ceq '64' -and ($en.Area + '\' + $en.Name) -ceq $tRvK)) { [void]$tc.Add($en) } }
    $w = TRun $tc (TGood) @('64: OID\EncodingType 1\CryptDllFormatObject\9.9 (SecurityException)'); T 'an unread key elsewhere does not hide a missing entry: both raised' ($w.M -ceq 'odd,gap' -and $w.Text -cmatch '1 of the entries Windows needs .*certdllverifyrevocation') $w.Text
    $w = TRun $tc (TGood) @('64: OID\EncodingType 1\CertDllVerifyRevocation (SecurityException)'); T 'the key above it was unread: a gap, and it is not called missing' ($w.M -ceq 'gap' -and $w.Text -cnotmatch 'entries Windows needs') $w.Text
    $w = TRun $tc (TGood) @('32on64: OID\EncodingType 1\CertDllVerifyRevocation (SecurityException)'); T 'that key in the 32-bit view excuses nothing in the other' ($w.M -ceq 'odd,gap') $w.Text
    $w = TRun (TClean) (TGood) @(0..299 | ForEach-Object { '64: OID\a\' + $_ + ' (SecurityException)' }); T 'many unread keys: counted, in one short line' ($w.M -ceq 'gap' -and $w.Text -cmatch 'and 275 more keys' -and $w.Text.Length -lt 5000) ([string]$w.Text.Length)
    $w = TRun $tc (TGood) (@(0..299 | ForEach-Object { '64: OID\a\' + $_ + ' (SecurityException)' }) + ('64: ' + $tRvK + ' (SecurityException)')); T 'behind many of them the unread key of Windows is still named' ($w.M -ceq 'gap' -and $w.Text -cmatch 'CertDllVerifyRevocation\\DEFAULT \(SecurityException\)') $w.Text
    $w = TRun $tc (TGood) @('64: OID (values: IOException)'); T 'only the values of a key above it were unread: the missing entry is raised' ($w.M -ceq 'odd,gap' -and $w.Text -cmatch '1 of the entries Windows needs .*certdllverifyrevocation') $w.Text
    $w = TRun $tc (TGood) @('64: ' + $tRvK + ' (values: IOException)'); T 'its own values were unread: a gap, and it is not called missing' ($w.M -ceq 'gap') $w.Text
    $w = TRun $tc (TGood) @('something nobody expected'); T 'a note this check cannot place excuses every entry, and is printed' ($w.M -ceq 'gap' -and $w.Text -cmatch 'nobody expected') $w.Text
    $ub = New-Object System.Collections.ArrayList; $eb = New-Object System.Collections.ArrayList
    Read-Registrations '64' (THive @{ 'OID' = @{ Bad = $null }; 'OID\A\B' = @{ Dll = @{ Kind = 'String'; Data = 'x.dll' } } }) $eb $ub
    T 'one value that cannot be read: its key is named, and the keys below it are read' ($eb.Count -eq 1 -and $ub.Count -eq 1 -and $ub[0] -ceq '64: OID (values: IOException)') ([string]::Join('|', @($ub)))
    # A numbered kind is Windows' own, and a product asks to come first.
    $tc = TAdd 'C:\Program Files\Validator\rev.dll' 'V' 'OID\EncodingType 0\CertDllVerifyCertificateChainPolicy' '#2'; $tc[$tc.Count - 1].Flags = $true
    $script:tDisk['c:\program files\validator\rev.dll'] = TFile 'valid' $false 'CN=Validator Ltd, O=Validator Ltd'
    $w = TRun $tc; T 'code that comes before Windows'' own for a numbered rule: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'CryptFlags') $w.Text
    $script:tDisk['c:\windows\system32\other.dll'] = TFile
    $w = TRun (TSet 'Providers\Trust\FinalPolicy' $tGen 'C:\Windows\System32\other.dll' 'SoftpubAuthenticode'); T 'the final answer asked of another Windows DLL, under the same function name: CRITICAL' ($w.M -ceq 'hit') $w.Text
    # A product in a check Windows makes by itself.
    $script:tDisk['c:\program files\validator\rev.dll'] = TFile 'valid' $false 'CN=Validator Ltd, O=Validator Ltd'
    $w = TRun (TAdd 'C:\Program Files\Validator\rev.dll' 'D' 'Providers\Trust\DiagnosticPolicy' $tGen)
    T 'a signed product DLL in a step of every ordinary check that Windows leaves empty: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'adds a step') $w.Text
    $w = TRun (TAdd 'C:\Program Files\Validator\rev.dll' 'F' 'OID\EncodingType 1\CryptDllFormatObject' '1.3.6.1.4.1.311.99.1')
    T 'a product that only shows data, even Microsoft''s kind: [INFO], no false alarm' ($w.M -ceq '') $w.Text
    foreach ($q in @(@('CryptDllVerifyEncodedSignature', '1.2.840.10045.4.3.2'), @('CryptDllVerifyEncodedSignature', '2.16.840.1.101.3.4.3.2'), @('CryptDllVerifyEncodedSignature', '1.3.14.3.2.29'), @('CryptDllDecodeObject', '1.3.6.1.5.5.7.1.3'))) {
        $w = TRun (TAdd 'C:\Program Files\Validator\rev.dll' 'V' ('OID\EncodingType 1\' + $q[0]) $q[1])
        T ('a product that handles ' + $q[1] + ', a standard: a WARNING') ($w.M -ceq 'odd') $w.Text
    }
    $w = TRun (TAdd 'WINTRUST.DLL' 'DllCanUnloadNow' 'OID\EncodingType 1\CryptDllDecodeObject' '#2099'); T 'any function of wintrust.dll to read Microsoft''s data: a WARNING' ($w.M -ceq 'odd') $w.Text
    $w = TRun (TAdd $tNt 'AnyDecode' 'OID\EncodingType 1\CryptDllDecodeObject' '#2099'); T 'any Windows DLL with a function named Decode: a WARNING' ($w.M -ceq 'odd') $w.Text
    # DLLs of Windows that are gone, and catalogs that do not answer.
    foreach ($q in 'cryptnet.dll', 'msisip.dll') {
        $tc = TClean; $script:tDisk['c:\windows\system32\' + $q] = TFile 'unread' $null '' $false
        $w = TRun $tc; T ($q + ' is not there, and Windows needs it: a WARNING that names it') ($w.M -ceq 'odd' -and $w.Text -cmatch ('(?m)^\[WARNING\] c:\\windows\\system32\\' + $q.Replace('.', '\.') + ' is not on this PC')) $w.Text
    }
    function TCat { param([string]$a) $g = TGood; $g.Catalogs = $a; return $g }
    $tc = TClean; foreach ($pa in @($script:tDisk.Keys)) { if ($pa -cnotmatch '\\wintrust\.dll\z' -and $script:tDisk[$pa].Os -eq $true) { $script:tDisk[$pa] = TFile 'unsigned' $false '' } }
    $w = TRun $tc (TCat 'no')
    T 'no catalog answers and the DLLs read as not signed: one gap that names the service, no CRITICAL' ($w.M -ceq 'gap' -and $w.Text -cmatch 'DLLs that help to judge signatures do not read as Windows'' own.*Cryptographic Services.*pwrshsip\.dll') $w.Text
    $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'none' $false ''
    $w = TRun $tc (TCat 'no')
    T 'an altered one among them is CRITICAL all the same' ($w.M -ceq 'hit,gap' -and $w.Text -cmatch '(?m)^\[CRITICAL\] c:\\windows\\system32\\pwrshsip\.dll') $w.Text
    $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false
    $w = TRun $tc (TCat 'no')
    T 'one that says Microsoft is part of that gap' ($w.M -ceq 'gap' -and $w.Text -cnotmatch 'its signature says Microsoft') $w.Text
    $tc = TClean; $w = TRun $tc (TCat 'no')
    T 'no catalog answers and nothing else is wrong: a gap' ($w.M -ceq 'gap') $w.Text
    $tc = TAdd 'C:\Program Files\Validator\rev.dll' 'V'; $w = TRun $tc (TCat 'no')
    T 'then a product''s DLL is not vouched for either: a gap' ($w.M -ceq 'gap' -and $w.Text -cmatch 'its DLL was not judged') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'unsigned' $false ''; $w = TRun $tc (TCat 'yes')
    T 'catalogs answer and one judge DLL reads as not signed: CRITICAL, with how to tell damage apart, and no advice to reinstall' ($w.M -ceq 'hit' -and $w.Text -cmatch 'sfc /verifyonly' -and $w.Text -cnotmatch 'reinstall Windows') $w.Text
    $script:tDisk['c:\windows\system32\msisip.dll'] = TFile 'none' $false ''; $w = TRun $tc (TCat 'yes')
    T 'beside an altered one the full advice stands' ($w.M -ceq 'hit' -and $w.Text -cmatch 'reinstall Windows') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false 'CN=Microsoft Helper, O=Evil'
    $w = TRun $tc; T 'a signer with Microsoft only in its first name: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = @{ Place = 'link'; There = $null; State = 'unread'; Os = $null; Signer = '' }
    $w = TRun $tc; T 'a judge DLL that is a link to another file: CRITICAL, no gap' ($w.M -ceq 'hit' -and $w.Text -cmatch 'pwrshsip\.dll .*is a link to another file') $w.Text
    $tc = TClean; for ($i = 0; $i -lt 90; $i++) { foreach ($q in 'same', ('p' + $i)) { $script:tDisk['c:\program files\v\' + $q + '.dll'] = TFile 'valid' $false 'CN=V, O=V'; [void]$tc.Add(@{ View = '64'; Area = $tVid; Name = ('{22222222-2222-3333-4444-' + $q.PadLeft(10, '0') + $i.ToString('00') + '}'); Dll = ('C:\Program Files\V\' + $q + '.dll'); Func = 'V'; List = $false }) } }
    $w = TRun $tc (TCat 'no'); $n = @($w.Lines | Where-Object { $_ -cmatch 'NOT performed' })[0].Length
    T 'many entries nobody can vouch for: one line of a size a person can read' ($w.M -ceq 'gap' -and $n -lt 9000 -and $w.Text -cmatch 'same\.dll \(64-bit programs, .*?; added entries: 90, the first' -and $w.Text -cmatch 'and 66 more added DLLs') ([string]$n)
    $script:tDisk['c:\program files\evil\x.dll'] = TFile 'valid' $false 'CN=V, O=V'
    $w = TRun (TSet $tFa.A $tFa.N 'C:\Program Files\Evil\x.dll' 'CORLockDownProvider') (TCat 'no'); T 'no catalog answers and a product''s DLL took the place of Windows'' own: CRITICAL all the same' ($w.M -cmatch '\Ahit' -and $w.Text -cmatch 'Evil\\x\.dll') $w.Text
    $tc = TAdd 'C:\Program Files\V\same.dll' 'V'; foreach ($en in $tc) { if ($en.Area -ceq $tFa.A -and $en.Name -ceq $tFa.N -and $en.View -ceq '64') { $en.Dll = 'C:\Windows\System32\other.dll' } }; $script:tDisk['c:\windows\system32\other.dll'] = TFile
    $w = TRun $tc (TCat 'no'); T 'an entry of Windows nobody can vouch for is named before added ones' ($w.M -ceq 'gap' -and $w.Text -cmatch 'other\.dll \(64-bit programs.*entries of Windows: 1, the first .*D41E4F1F.*same\.dll') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = @{ Place = 'link'; There = $null; State = 'unread'; Os = $null; Signer = '' }; $script:tDisk['c:\windows\system32\msisip.dll'] = TFile 'unread' $null '' $false
    $w = TRun $tc @{ Program = @{ Own = 'HashMismatch'; Altered = 'HashMismatch'; Error = '' }; Script = (TGood).Script }
    T 'a linked and a missing judge DLL are said even where no signature answer counts' ($w.M -ceq 'hit,odd,gap' -and $w.Text -cmatch 'pwrshsip\.dll .*is a link' -and $w.Text -cmatch 'msisip\.dll is not on this PC') $w.Text
    foreach ($q in @(@('C:\Program Files\Evil\x.dll', 'CORLockDownProvider'), @($tNt, 'DbgUiContinue'), @('', 'CORLockDownProvider'))) {
        $tc = TSet $tFa.A $tFa.N $q[0] $q[1]; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false 'CN=Evil, O=Evil'
        $w = TRun $tc; T ('a lesser entry changed to "' + $q[0] + '" does not hide a replaced judge DLL: both CRITICAL') ($w.M -ceq 'hit' -and $w.Text -cmatch 'D41E4F1F' -and $w.Text -cmatch '(?m)^\[CRITICAL\] c:\\windows\\system32\\pwrshsip\.dll') $w.Text
    }
    foreach ($q in @(@($tVid, $tPe), @('OID\EncodingType 1\CryptDllEncodeObject', '#2000'), @('OID\EncodingType 0\CryptSIPDllPutSignedDataMsg', $tPe), @('Providers\Trust\DiagnosticPolicy', '{573E31F8-DDBA-11D0-8CCB-00C04FC295EE}'))) {
        $tc = TSet $q[0] $q[1] $tNt 'DbgUiContinue'; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false 'CN=Evil, O=Evil'
        $w = TRun $tc; T ('nor does ' + $q[0] + '\' + $q[1] + ' -> ntdll!DbgUiContinue') ($w.M -ceq 'hit' -and $w.Text -cmatch '(?m)^\[CRITICAL\] c:\\windows\\system32\\pwrshsip\.dll' -and $w.Text -cmatch 'proves nothing while the above stands') $w.Text
    }
    # One broken judge can make every genuine DLL read wrong.
    $tc = TSet 'OID\EncodingType 0\CryptSIPDllVerifyIndirectData' '{DE351A43-8E59-11D0-8C47-00C04FC295EE}' $tNt 'DbgUiContinue'
    $nb = 0; foreach ($pa in @($script:tDisk.Keys)) { if ($script:tDisk[$pa].Os -eq $true -and $pa -cnotmatch 'ntdll') { $script:tDisk[$pa] = TFile 'strange' $false ''; $nb++ } }
    $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'valid' $false 'CN=Evil, O=Evil'
    $w = TRun $tc; $nc = @($w.Lines | Where-Object { $_ -cmatch '\A\[CRITICAL\]' })
    T 'every judge DLL reads wrong: the changed entry, the one signed by another and one line that names the rest' ($w.M -ceq 'hit' -and $nb -gt 20 -and $nc.Count -eq 3 -and $nc[0] -cmatch 'DE351A43' -and $w.Text -cmatch '(?m)^\[CRITICAL\] c:\\windows\\system32\\pwrshsip\.dll .*CN=Evil' -and $w.Text -cmatch '(?m)^\[CRITICAL\] [0-9]+ DLLs .*answer wrongly.*wintrust\.dll') ([string]$nc.Count + ' ' + $w.Text)
    foreach ($q in @(@(3, 3), @(4, 1))) {
        $tc = TClean; $k4 = @('c:\windows\system32\pwrshsip.dll', 'c:\windows\system32\msisip.dll', 'c:\windows\system32\wintrust.dll', 'c:\windows\system32\cryptnet.dll')
        foreach ($pa in $k4[0..($q[0] - 1)]) { $script:tDisk[$pa] = TFile 'none' $false '' }
        $w = TRun $tc; $nc = @($w.Lines | Where-Object { $_ -cmatch '\A\[CRITICAL\]' }); $all4 = $true; foreach ($pa in $k4[0..($q[0] - 1)]) { if (-not (($nc -join ' ').Contains($pa))) { $all4 = $false } }
        T ([string]$q[0] + ' judge DLLs replaced: each is named, in ' + $q[1] + ' CRITICAL line(s)') ($w.M -ceq 'hit' -and $nc.Count -eq $q[1] -and $all4) $w.Text
    }
    foreach ($q in @(@('valid', 'CN=Evil, O=Evil'), @('none', ''), @('unsigned', ''))) {
        $tc = TClean; foreach ($pa in $k4) { $script:tDisk[$pa] = TFile $q[0] $false $q[1] }
        $w = TRun $tc; T ('four replaced (' + $q[0] + ') among many good ones: it is not explained away') ($w.M -ceq 'hit' -and $w.Text -cmatch '\[CRITICAL\] 4 DLLs .* others read as Windows'' own\. The ones that do not .*msisip\.dll' -and $w.Text -cnotmatch 'answer wrongly') $w.Text
    }
    $tc = TClean; foreach ($pa in @($script:tDisk.Keys)) { if ($script:tDisk[$pa].Os -eq $true) { $script:tDisk[$pa] = TFile 'valid' $false 'CN=Evil, O=Evil' } }
    $w = TRun $tc; T 'all of them signed by another company: it is not explained away' ($w.M -ceq 'hit' -and $w.Text -cmatch '\[CRITICAL\] [0-9]+ DLLs' -and $w.Text -cnotmatch 'answer wrongly|others read') $w.Text
    $tc = TSet $tFa.A $tFa.N $tNt 'DbgUiContinue'
    foreach ($q in @(@('bad', 'none', '4'), @('good', 'valid', '5'))) { $script:tDisk['c:\program files\v\' + $q[0] + '.dll'] = TFile $q[1] $false 'CN=V, O=V'; [void]$tc.Add(@{ View = '64'; Area = $tVid; Name = ('{11111111-2222-3333-4444-55555555555' + $q[2] + '}'); Dll = ('C:\Program Files\V\' + $q[0] + '.dll'); Func = 'V'; List = $false }) }
    $w = TRun $tc; T 'added DLLs beside a changed entry: both raised, and the line says which does not read as signed' ($w.M -ceq 'hit,odd' -and $w.Text -cmatch '(?m)V\\bad\.dll.*does not read as validly signed' -and $w.Text -cmatch '(?m)V\\good\.dll.*could not be judged') $w.Text
    $tc = TSet $tFa.A $tFa.N 'C:\Windows\Temp\other.dll' 'CORLockDownProvider'; $script:tDisk['c:\windows\temp\other.dll'] = TFile
    $w = TRun $tc; T 'a genuine Windows DLL in an open folder below Windows, for an entry of Windows: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'none' $false ''
    $w = TRun $tc @{ Program = @{ Own = 'HashMismatch'; Altered = 'HashMismatch'; Error = '' }; Script = (TGood).Script }
    T 'with answers known to be wrong, a judge DLL that reads as altered is not accused' ($w.M -ceq 'odd,gap' -and $w.Text -cnotmatch 'helps to judge') $w.Text
    # Which script speaks for the PC.
    $sN = @{ Own = 'NotSigned'; Altered = 'NotSigned'; Error = '' }; $sV = @{ Own = 'Valid'; Altered = 'HashMismatch'; Error = '' }; $sL = @{ Own = 'HashMismatch'; Altered = 'Valid'; Error = '' }; $sE = @{ Own = 'Valid'; Altered = ''; Error = 'held' }
    foreach ($q in @(@('one Windows does not read (Server 2022), then one that reads as it should', @($sN, $sV), 'works'), @('none reads as it should', @($sN, $sN), 'broken'), @('an altered copy was accepted, behind one that is fine', @($sV, $sL), 'lies'), @('one could not be tested, one reads wrong', @($sE, $sN), 'broken'), @('the only one could not be tested', @($sE), 'unread'), @('there is none', @(), 'none'))) {
        $g = Get-TestGrade (Select-ScriptTest $q[1]); T ('scripts to test with: ' + $q[0] + ': ' + $q[2]) ($g -ceq $q[2]) $g
    }
    # Where nobody could test the answers.
    $tUn = @{ Program = @{ Own = 'Valid'; Altered = ''; Error = 'UnauthorizedAccessException: no' }; Script = (TGood).Script }
    $tc = TAdd 'C:\Program Files\Validator\rev.dll' 'V'; $w = TRun $tc $tUn
    T 'the test copy could not be written: a product''s DLL is part of the gap, not a WARNING of its own' ($w.M -ceq 'gap' -and $w.Text -cmatch 'its DLL was not judged') $w.Text
    $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'none' $false ''; $w = TRun $tc $tUn
    T 'and a judge DLL that is not Windows'' own is CRITICAL even then' ($w.M -ceq 'hit,gap') $w.Text
    $script:tDisk['c:\program files\x\evil.dll'] = TFile 'none' $false ''; $w = TRun (TAdd 'C:\Program Files\X\evil.dll' 'V') $tUn
    T 'an added DLL with no valid signature is a WARNING even then' ($w.M -ceq 'odd,gap') $w.Text
    $tTwo = TAdd 'C:\Program Files\Validator\rev.dll' 'V'; $w = TRun $tTwo @{ Program = @{ Own = 'UnknownError'; Altered = 'UnknownError'; Error = '' }; Script = (TGood).Script }
    T 'with answers known to be wrong, a product''s DLL is a WARNING' ($w.M -ceq 'odd,gap' -and $w.Text -cmatch 'rev\.dll ! V"; its DLL could not be judged') $w.Text
    $w = TRun (TClean) @{ Program = @{ Own = 'NotSigned'; Altered = 'Valid'; Error = '' }; Script = (TGood).Script }
    T 'an altered program accepted while the real one is refused: CRITICAL' ($w.M -ceq 'hit') $w.Text
    # Many, and the 32-bit view.
    $tc = TClean; for ($i = 0; $i -lt 40; $i++) { [void]$tc.Add(@{ View = '64'; Area = $tVid; Name = ('{11111111-2222-3333-4444-5555555555' + $i.ToString('00') + '}'); Dll = '\\h\s\a.dll'; Func = 'V'; List = $false }) }
    $w = TRun $tc; T '40 added DLLs: each entry is named' (@($w.Lines | Where-Object { $_ -cmatch '5555555555[0-9][0-9]\}' }).Count -eq 40) ([string]@($w.Lines).Count)
    $tc = New-Object System.Collections.ArrayList; foreach ($en in (TClean)) { if (-not ($en.View -ceq '32on64' -and $en.Area -ceq $tVid -and $en.Name -ceq '{06C9E010-38CE-11D4-A2A3-00104BD35090}')) { [void]$tc.Add($en) } }
    $w = TRun $tc; T 'an entry gone from the 32-bit view alone: [INFO] that says so' ($w.M -ceq '' -and $w.Text -cmatch '(?m)^\[INFO\] 1 entries the measured .*32-bit oid\\encodingtype 0\\cryptsipdllverifyindirectdata\\\{06c9e010') $w.Text
    $tc = New-Object System.Collections.ArrayList; foreach ($en in (TClean)) { if (-not ($en.View -ceq '32on64' -and ($en.Name -ceq '{0F79DECF-0727-4F6D-8BA1-55616D16EE75}' -or $en.Area -cmatch '\\(AggregateSSLHandshakeTime|CryptsvcDllCtrl|GetSecureTime)\z'))) { [void]$tc.Add($en) } }
    $w = TRun $tc; T 'what a clean 64-bit Windows lacks in its 32-bit view is not counted' ($w.M -ceq '' -and $w.Text -cnotmatch 'entries the measured') $w.Text
    # What is printed and saved.
    $tc = TSet $tVid $tPe $tNt 'DbgUiContinue'
    $tl = Get-EarlyLine $tc $tKnown $tWin
    T 'a changed judge is said before Windows is asked anything' ($tl -cmatch '\A\[CRITICAL\] 1 of the entries .*C689AAB8.*ntdll\.dll ! DbgUiContinue') $tl
    T 'and nothing is said early on a clean PC or about an added entry' ((Get-EarlyLine (TClean) $tKnown $tWin) -ceq '' -and (Get-EarlyLine (TAdd 'C:\ProgramData\evil.dll' 'V') $tKnown $tWin) -ceq '') ''
    function TEnd { param($q) return ('{0} {1} {2}' -f $q.V.Hit, $q.V.Odd, $q.V.Gap) }
    $te = Get-Ending $null 'it broke'
    T 'a check that failed: a raised gap that says so' ((TEnd $te) -ceq 'False False True' -and $te.Lines[0] -cmatch 'NOT performed.*it broke') ((TEnd $te) + ' ' + $te.Lines[0])
    T 'a verdict without a line is a failure too' ((TEnd (Get-Ending @{ Lines = @(); Hit = $false; Odd = $false; Gap = $false } '')) -ceq 'False False True') ''
    T 'any other verdict is passed on as it is' ((TEnd (Get-Ending @{ Lines = @('x'); Hit = $true; Odd = $false; Gap = $false } '')) -ceq 'True False False') ''
    foreach ($q in @(@('Valid', 'valid'), @('NotSigned', 'unsigned'), @('HashMismatch', 'none'), @('NotTrusted', 'none'), @('UnknownError', 'strange'), @('NotSupportedFileFormat', 'strange'), @('', 'strange'))) { T ('Windows says "' + $q[0] + '": ' + $q[1]) ((ConvertTo-SigState $q[0]) -ceq $q[1]) (ConvertTo-SigState $q[0]) }
    # Nothing that is not local is even looked at, and no link is followed.
    $tLa = ${function:Get-LinkAnswer}; $script:tAsked = 0; $script:DriveKindProbe = { param($l) if ($l -ceq 'z') { 'Network' } else { 'Fixed' } }
    try {
        Set-Item function:script:Get-LinkAnswer { param([string]$Path) $script:tAsked++; return 'yes' }
        $f1 = Get-DllFacts '\\h\s\never.dll'; $f2 = Get-DllFacts 'z:\never.dll'
        T 'a DLL on a share or a mapped drive is not looked at in any way' ((Test-Same ([string]$script:tAsked) '0') -and $null -eq $f1.There -and $null -eq $f2.There -and $f1.Place -ceq 'remote' -and $f2.Place -ceq 'remote') ([string]$script:tAsked + ' ' + $f1.Place + ' ' + $f2.Place)
        $f1 = Get-DllFacts 'c:\never\linked.dll'
        T 'a DLL behind a link is not looked at' ((Test-Same ([string]$script:tAsked) '1') -and $f1.Place -ceq 'link' -and $null -eq $f1.There -and $f1.State -ceq 'unread') ($f1.Place + ' ' + $f1.State)
    } finally { Set-Item function:script:Get-LinkAnswer $tLa; $script:DriveKindProbe = $null }

    # The machine's language must not matter.
    $tOld = [Threading.Thread]::CurrentThread.CurrentCulture
    try {
        [Threading.Thread]::CurrentThread.CurrentCulture = New-Object Globalization.CultureInfo 'tr-TR'
        $w = TRun (TClean); T 'under a Turkish regional format a clean Windows is clean' ($w.M -ceq '') $w.Text
        $w = TRun (TSet $tVid $tPe $tNt 'DbgUiContinue'); T 'and the known attack is CRITICAL' ($w.M -ceq 'hit') $w.Text
    } finally { [Threading.Thread]::CurrentThread.CurrentCulture = $tOld }

    # Read from this file's own syntax tree.
    $tAst = [Management.Automation.Language.Parser]::ParseFile($PSCommandPath, [ref]$null, [ref]$null)
    $tUse = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.CommandAst] -and $n.GetCommandName() -cmatch 'AuthenticodeSignature\z|\AGet-Item\z|\AGet-Content\z|\ATest-Path\z' }, $true) | ForEach-Object { $x = $_.Parent; while ($x -and $x -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $x = $x.Parent }; $(if ($x) { $x.Name } else { '(body)' }) } | Sort-Object -Unique)
    T 'only the functions that ask about a file open one (and Write-Marker its folder)' (($tUse -join ',') -ceq 'Get-DllFacts,Test-AlteredProgram,Test-AlteredScript,Test-CatalogAnswer,Write-Marker') ($tUse -join ',')
    $tIo = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.TypeExpressionAst] -and [string]$n.TypeName.FullName -cmatch '(?i)(\A|\.)(File|Directory|FileInfo|DirectoryInfo|FileStream|StreamReader|FileVersionInfo|Assembly)\z' }, $true) | ForEach-Object { $x = $_.Parent; while ($x -and $x -isnot [Management.Automation.Language.FunctionDefinitionAst]) { $x = $x.Parent }; $(if ($x) { $x.Name } else { '(body)' }) } | Sort-Object -Unique)
    T 'and the same for the .NET ways to open one' (($tIo -join ',') -ceq 'Get-LinkAnswer,Remove-OldCopies,Test-AlteredProgram,Test-AlteredScript,Test-CatalogAnswer') ($tIo -join ',')
    $tOps = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.BinaryExpressionAst] -and [string]$n.Operator -cmatch '\AI(eq|ne|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)\z' }, $true) | Where-Object { $_.Left.Extent.Text -cnotmatch 'Count|\.Os\z|tFail|Length|\.M\z|LASTEXITCODE|\.N\z|\$Bytes|\$gaps|Get-SignatureOffset|ToUInt16|\$n\z' -and $_.Right.Extent.Text -cnotmatch '\A"`r\?`n"\z|\A\$null\z' -and $_.Left.Extent.Text -cnotmatch '\A\$(null|false)\z' })
    $tCul = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.MemberExpressionAst] -and [string]$n.Member.Extent.Text -cmatch '\A(Invariant|Current)Culture|IgnoreCase\z' -and [string]$n.Expression.Extent.Text -cmatch 'StringCompar' }, $true))
    T 'every comparison that names its rule says Ordinal' ($tCul.Count -eq 0) (@($tCul | ForEach-Object { $_.Extent.Text }) -join ' | ')
    T 'no text is compared by language rules' ($tOps.Count -eq 0) (@($tOps | ForEach-Object { $_.Extent.Text }) -join ' | ')

    if ($script:tFail) { '[FAIL] sig_provider_check self-test: ' + $script:tFail + ' case(s) failed.'; exit 1 }
    '[OK] sig_provider_check self-test passed.'
    exit 0
}

$why = ''; $v = $null
# A 32-bit PowerShell on a 64-bit Windows is shown SysWOW64 as System32 and
# asks the 32-bit judges, so the 64-bit one does the work.
if ([Environment]::Is64BitOperatingSystem -and -not [Environment]::Is64BitProcess) {
    $big = [Environment]::GetFolderPath('Windows') + '\Sysnative\WindowsPowerShell\v1.0\powershell.exe'
    try { & $big -NoProfile -NonInteractive -ExecutionPolicy Bypass -File $PSCommandPath -MarkerDir $MarkerDir; exit $LASTEXITCODE }
    catch { $why = 'this is a 32-bit PowerShell and the 64-bit one did not start: ' + (ConvertTo-PrintableText $_.Exception.Message) }
}
if (-not $why) { try {
    $sysDir = [Environment]::SystemDirectory; $rootDir = Split-Path -Parent $sysDir
    $views = $(if ([Environment]::Is64BitOperatingSystem) { @('64', '32on64') } else { @('32') })
    $entries = New-Object System.Collections.ArrayList; $unread = New-Object System.Collections.ArrayList
    foreach ($w in $views) {
        $h = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $(if (Test-Same $w '64') { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }))
        try { Read-Registrations $w $h $entries $unread } finally { $h.Close() }
    }
    $script:ProgramDirs = @(foreach ($d in 'ProgramFiles', 'ProgramFilesX86') { $q = [Environment]::GetFolderPath($d, 'DoNotVerify'); if ($q) { (ConvertTo-PlainLower $q).TrimEnd('\') } })
    if ($script:ProgramDirs.Count -eq 0) { throw 'Windows did not say where Program Files is' }
    $table = ConvertTo-KnownTable $script:KnownText
    # Asking about a file loads the registered judge into this process, and a
    # planted one can end it. What the setting alone shows is said first.
    $early = Get-EarlyLine $entries $table $rootDir
    if ($early) { $early; try { Write-Marker -Name 'sigprov_hit' -Sev 'CRITICAL' } catch { } }
    Remove-OldCopies ([IO.Path]::GetTempPath())
    $tests = @{ Program = (Test-AlteredProgram $sysDir); Script = (Test-AlteredScript $sysDir); Left = ''; Catalogs = (Test-CatalogAnswer $sysDir) }
    if ($tests.Program) { $tests.Left = $tests.Program.Left }
    $v = Get-ProvVerdict $entries $unread $tests $table $rootDir $views { param($p) Get-DllFacts $p }
} catch { $v = $null; $why = ConvertTo-PrintableText ((Get-Reason $_.Exception) + ': ' + $_.Exception.Message) } }
$end = Get-Ending $v $why
foreach ($l in $end.Lines) { $l }
try {
    if ($end.V.Hit) { Write-Marker -Name 'sigprov_hit' -Sev 'CRITICAL' }
    if ($end.V.Odd) { Write-Marker -Name 'sigprov_odd' -Sev 'WARNING' }
    if ($end.V.Gap) { Write-Marker -Name 'sigprov_gap' -Sev 'WARNING' }
    Write-Marker -Name 'sigprov_done' -Sev 'done'
} catch { ('sig_provider_check: the verdict above could not be saved for the bat (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
