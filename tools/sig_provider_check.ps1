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
#     CRITICAL. Where the DLL is not one that judges files, another DLL of
#     Windows is a WARNING: another Windows version may use it;
#   * an entry no clean Windows was measured to have: [INFO] only for a validly
#     signed DLL in Program Files or a DLL folder of Windows, that does not
#     take over something Windows judges itself; a DLL of Windows only with a
#     function made for that step. Anything else is a WARNING;
#   * an entry Windows needs, gone -> WARNING; another one, gone -> [INFO];
#   * the altered file accepted -> CRITICAL; Windows' own file refused ->
#     WARNING: signature answers mean nothing either way;
#   * a DLL the table names that is not Windows' own file -> CRITICAL;
#   * a registration that could not be read, or a test that could not be
#     made -> a raised gap, never [OK].
# Text from the registry is compared by character code, never by language.
# No path from the registry is opened unless it is on a local drive and runs
# through no link.
#
# NOT SEEN: a judge that lies only about the attacker's own files while its
# registration and file are Windows' own (a patched process); the 32-bit view
# is compared but not tested with an altered file. The table is one build's;
# client Windows was not measured.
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
# elliptic curves, DSA, the older hashes, NIST, or Microsoft.
$script:Standard = '\A#[0-9]+\z|\A(1\.2\.840\.(113549|10045|10040|10046)|1\.3\.(14\.3\.2|36\.3|132)|2\.16\.840\.1\.101\.3\.4|1\.3\.6\.1\.4\.1\.311|1\.3\.6\.1\.5\.5\.7)(\.|\z)'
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

# PURE. The DLL an entry names -> @{ Short; Path }. Short is the table's form;
# '?' marks a place the table never uses. $Root: the Windows folder.
function Get-DllRef {
    param([string]$Raw, [string]$View, [string]$Root)
    if ($Raw.Length -eq 0) { return @{ Short = ''; Path = ''; Bare = $false } }
    $t = (ConvertTo-PlainLower $Raw).Replace('/', '\'); $w = (ConvertTo-PlainLower $Root).TrimEnd('\')
    # Windows fills in variables here, as the program that asks has them.
    $x86 = $script:ProgramDirs[$script:ProgramDirs.Count - 1]; $pf = $(if (Test-Same $View '32on64') { $x86 } else { $script:ProgramDirs[0] })
    foreach ($v in @(@('%systemroot%\', $w), @('%windir%\', $w), @('%programfiles%\', $pf), @('%commonprogramfiles%\', ($pf + '\common files')), @('%programfiles(x86)%\', $x86), @('%commonprogramfiles(x86)%\', ($x86 + '\common files')), @('%programw6432%\', $script:ProgramDirs[0]))) {
        if ($t.StartsWith($v[0], [StringComparison]::Ordinal)) { $t = $v[1] + '\' + $t.Substring($v[0].Length); break }
    }
    $sys = $w + $(if (Test-Same $View '32on64') { '\syswow64\' } else { '\system32\' })
    if ($t -cnotmatch '[\\:%]') {
        if ($t -cnotmatch '\.') { $t = $t + '.dll' }
        return @{ Short = $t; Path = $sys + $t; Bare = $true }
    }
    foreach ($p in $sys, ($w + '\system32\')) {
        if ($t.StartsWith($p, [StringComparison]::Ordinal)) {
            $rest = $t.Substring($p.Length)
            return @{ Short = $(if ($rest -cmatch '\\') { 'sys\' + $rest } else { $rest }); Path = $sys + $rest; Bare = $false }
        }
    }
    $fw = $w + '\microsoft.net\framework' + $(if (Test-Same $View '64') { '64\' } else { '\' })
    if ($t.StartsWith($fw, [StringComparison]::Ordinal)) { return @{ Short = 'fw\' + $t.Substring($fw.Length); Path = $t; Bare = $false } }
    return @{ Short = '?' + $t; Path = $t; Bare = $false }
}

# PURE. A folder only administrators write to by default: Program Files, and
# the DLL folders of Windows themselves, not what lies below them (Tasks and
# spool\drivers\color there are open to others). A short (8.3) name or .. can
# lead anywhere, so neither counts. $Path comes from Get-DllRef.
function Test-SafeFolder {
    param([string]$Path, [string]$Root)
    if ($Path -cmatch '~|\\\.{1,2}\\|\\\\|[ .]\\|\A\\') { return $false }
    foreach ($d in $script:ProgramDirs) { if ($Path.StartsWith(($d + '\'), [StringComparison]::Ordinal)) { return $true } }
    $w = (ConvertTo-PlainLower $Root).TrimEnd('\') + '\'
    if (-not $Path.StartsWith($w, [StringComparison]::Ordinal)) { return $false }
    return ($Path.Substring($w.Length) -cmatch '\A(system32|syswow64)\\(windowspowershell\\v1\.0\\)?[^\\]+\z|\Amicrosoft\.net\\framework(64)?\\v[0-9.]+\\[^\\]+\z')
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
# table: 'dll!function' -> list of areas, and every DLL it names.
function Get-KnownPairs {
    param($Known)
    $r = @{ Steps = (New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)); Dlls = (New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)) }
    foreach ($k in $Known.Keys) {
        $a = $k.Substring(0, $k.IndexOf('|'))
        foreach ($w in $Known[$k]) {
            $p = $w.Dll + '!' + $w.Func; [void]$r.Dlls.Add($w.Dll)
            if (-not $r.Steps.ContainsKey($p)) { $r.Steps[$p] = New-Object System.Collections.ArrayList }
            if (-not (Test-OnList $a $r.Steps[$p])) { [void]$r.Steps[$p].Add($a) }
        }
    }
    return $r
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
    $extra = New-Object System.Collections.ArrayList; $touch = $false
    foreach ($n in @($Vals.Keys)) {
        $l = ConvertTo-PlainLower $n
        if ($l.Length -eq 0) { continue }
        if (Test-OnList $l (@($dllName) + $fns)) { $mine[$l] = $Vals[$n]; $touch = $true; continue }
        if (Test-OnList $l @('dll', '$dll', 'funcname', '$function', 'cryptflags', 'defaultid', 'callbackallocfunction', 'callbackfreefunction')) { $touch = $true }
        [void]$extra.Add('a value "' + $n + '"')
    }
    $o = New-Object System.Collections.ArrayList
    if (-not $touch) { return ,$o }
    $dlls = @('')
    if ($mine.ContainsKey($dllName)) {
        $k = [string]$mine[$dllName].Kind; $x = $mine[$dllName].Data
        if ($isList) { $fits = (Test-Same $k 'MultiString') } else { $fits = (Test-OnList $k @('String', 'ExpandString')) }
        if (-not $fits) { [void]$extra.Add('its DLL as a value of the kind ' + $k) }
        $dlls = $(if (Test-OnList $k @('String', 'ExpandString', 'MultiString')) { @($x | ForEach-Object { [string]$_ } | Where-Object { $_.Length -gt 0 }) } else { @('(a value of the kind ' + $k + ')') })
        # An emptied list names nothing; an emptied single value is an entry.
        if (@($dlls).Count -eq 0) { if ($isList -and $extra.Count -eq 0) { return ,$o }; $dlls = @('') }
    }
    $txt = @(foreach ($n in $fns) {
        if (-not $mine.ContainsKey($n)) { ''; continue }
        $k = [string]$mine[$n].Kind
        if (Test-OnList $k @('String', 'ExpandString')) { [string]$mine[$n].Data } else { [void]$extra.Add('its function as a value of the kind ' + $k); '(a value of the kind ' + $k + ')' }
    })
    # An identifier means the same in either case.
    if ($usage) { $txt[2] = ([string]$txt[2]).ToUpperInvariant() }
    foreach ($d in $dlls) { [void]$o.Add(@{ View = $View; Area = $Area; Name = $Name; Dll = $d; Func = ($txt -join '/'); List = $isList; Extra = ($extra -join ', ') }) }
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
# unread; Os; Signer }. $Believe: do Windows' signature answers mean anything
# here? Returns @{ G = ok|hit|odd|listed|unread; Why; Want; Path; Own; Signer }.
# Own: it names Windows' own DLL as the table does.
function Get-EntryGrade {
    param($E, $Known, $Pairs, [string]$Root, [scriptblock]$Facts, [bool]$Believe)
    $r = Get-PlainGrade $E $Known $Pairs $Root $Facts $Believe
    if ($E.Extra -and -not (Test-Same $r.G 'hit')) {
        $r.Why = $(if ((Test-Same $r.G 'ok') -or -not $r.Why) { '' } else { $r.Why + '; ' }) + 'the entry also holds ' + (ConvertTo-PrintableText $E.Extra) + ', which a clean Windows does not keep there'
        $r.G = 'odd'
    }
    return $r
}

function Get-PlainGrade {
    param($E, $Known, $Pairs, [string]$Root, [scriptblock]$Facts, [bool]$Believe)
    $ref = Get-DllRef $E.Dll $E.View $Root
    $r = @{ G = ''; Why = ''; Want = ''; Path = $ref.Path; Own = $false; Signer = '' }
    $area = ConvertTo-PlainLower $E.Area; $name = ConvertTo-PlainLower $E.Name; $key = $area + '|' + $name
    $want = @(); if ($Known.ContainsKey($key)) { $want = @($Known[$key]) }
    $sameDll = $false
    foreach ($w in $want) {
        if (Test-Same $w.Dll $ref.Short) {
            $sameDll = $true
            if (Test-Same $w.Func $E.Func) {
                $r.Own = $true; $r.G = 'ok'
                # MEASURED: only wintrust.dll is named without its folder.
                if ($ref.Bare -and -not (Test-Same $ref.Short 'wintrust.dll')) { $r.G = 'odd'; $r.Want = 'the same with its folder'; $r.Why = 'named without a folder, so a program may load a file of that name from a folder of its own' }
                return $r
            }
        }
    }
    if ($want.Count) { $r.Want = $want[0].Dll + $(if ($want[0].Func) { ' ! ' + $want[0].Func } else { '' }) }
    $lowFunc = ConvertTo-PlainLower $E.Func; $steps = @(); if ($Pairs.Steps.ContainsKey($ref.Short + '!' + $E.Func)) { $steps = @($Pairs.Steps[$ref.Short + '!' + $E.Func]) }
    if ($want.Count -and $sameDll) {
        if (Test-OnList $want[0].Dll @('wintrust.dll', '')) { $r.G = 'hit'; $r.Why = $(if ($want[0].Dll) { 'another function of the same DLL' } else { 'another rule' }) }
        elseif ($lowFunc -cmatch '\Adll' -or ($steps.Count -and -not (Test-OnList $area $steps))) { $r.G = 'hit'; $r.Why = 'a function of the same DLL that is not made for this step' }
        else { $r.G = 'odd'; $r.Why = 'another function of the same DLL, which another Windows version may use' }
        return $r
    }
    if ($want.Count -and -not $want[0].Dll) { $r.G = 'hit'; $r.Why = 'a clean Windows names no DLL there'; return $r }
    if (-not $E.Dll) { $r.G = $(if ($want.Count) { 'hit' } else { 'odd' }); $r.Why = 'it names no DLL'; return $r }
    $f = & $Facts $ref.Path; $r.Signer = [string]$f.Signer
    $osOwn = ($Believe -and (Test-Same $f.State 'valid') -and $f.Os -eq $true)
    $safe = Test-SafeFolder $ref.Path $Root; $here = (Test-Same $f.Place 'local')
    if ($want.Count -and -not $E.List) {
        # An entry Windows has, naming another DLL.
        $base = $ref.Short.Substring($ref.Short.LastIndexOf('\') + 1); $wBase = $want[0].Dll.Substring($want[0].Dll.LastIndexOf('\') + 1)
        if ($osOwn -and $safe -and (Test-Same $base $wBase)) { $r.G = 'odd'; $r.Why = 'Windows'' own file of the same name, in another folder'; return $r }
        if ($here -and $area -cnotmatch '\\cryptsipdll' -and -not (Test-OnList $want[0].Dll $script:JudgeDlls)) {
            # Not a judge of files: another Windows version may differ.
            if ($false -eq $f.There) { $r.G = 'odd'; $r.Why = 'another DLL, which is not there'; return $r }
            if ($null -eq $f.There -or (Test-Same $f.State 'unread')) { $r.G = 'unread'; $r.Why = 'it names another DLL than a clean Windows, and that DLL could not be read'; return $r }
            if (-not $Believe) { $r.G = 'odd'; $r.Why = 'another DLL, which could not be judged, because signature answers on this PC cannot be relied on'; return $r }
            if ($osOwn -and $safe) { $r.G = 'odd'; $r.Why = 'another DLL of Windows, which another Windows version may use'; return $r }
        }
        $r.G = 'hit'; $r.Why = 'another DLL'; return $r
    }
    # An entry no clean Windows was measured to have.
    $r.Want = ''
    if (-not $here) {
        $r.G = 'odd'; $r.Why = $(if (Test-Same $f.Place 'remote') { 'its DLL is on another computer, and was not opened' } elseif (Test-Same $f.Place 'link') { 'its DLL is reached through a link, which this check does not follow' } else { 'its DLL is not at a plain place on a local drive, and was not opened' }); return $r
    }
    if (-not $safe) { $r.G = 'odd'; $r.Why = 'its DLL is not in Program Files or in a DLL folder of Windows, so an ordinary user may be able to replace it'; return $r }
    if ($null -eq $f.There) { $r.G = 'unread'; $r.Why = 'its DLL could not be looked at'; return $r }
    if (-not $f.There) {
        if ($ref.Bare) { $r.G = 'odd'; $r.Why = 'its DLL is named without a folder and is not in the Windows system folder, so any folder a program searches can supply it'; return $r }
        $r.G = 'listed'; $r.Why = 'its DLL is not there, so nothing is loaded'; return $r
    }
    if (-not $Believe) { $r.G = 'odd'; $r.Why = 'its DLL could not be judged, because signature answers on this PC cannot be relied on'; return $r }
    if (Test-Same $f.State 'unread') { $r.G = 'unread'; $r.Why = 'its DLL''s signature could not be read'; return $r }
    if (-not (Test-Same $f.State 'valid')) { $r.G = 'odd'; $r.Why = 'its DLL has no valid signature'; return $r }
    if ($null -eq $f.Os) { $r.G = 'unread'; $r.Why = 'Windows did not say whether its DLL is its own'; return $r }
    $harmless = ($area -cmatch $script:Harmless)
    if ($E.List -and -not $Known.ContainsKey($area + '|default') -and -not $harmless) { $r.G = 'odd'; $r.Why = 'a clean Windows keeps no list of DLLs for this step'; return $r }
    if ($f.Os -eq $true) {
        # A DLL of Windows is an answer only where its function is made for
        # this step: the known attack borrows one that always says yes.
        $made = ($harmless -or (Test-OnList $area $steps))
        $tail = $(if ($area -cmatch '\\cryptsipdll([a-z0-9]+)\z') { $Matches[1] } else { '' })
        if (-not $made -and $tail -and $lowFunc.EndsWith($tail, [StringComparison]::Ordinal)) { $made = $true }
        if (-not $made -and $tail -and -not $Pairs.Dlls.Contains($ref.Short) -and $ref.Short -cmatch '\A[^\\]*sip[^\\]*\z' -and $lowFunc -cnotmatch '\Adll' -and $lowFunc) { $made = $true }
        if (-not $made -and $area -cmatch '\\cryptdlldecodeobject(ex)?\z' -and ($name -cnotmatch $script:Standard -or ((Test-OnList $ref.Short @('wintrust.dll', 'cryptdlg.dll', 'inetcomm.dll')) -and $lowFunc -cmatch 'decode(ex)?\z'))) { $made = $true }
        if (-not $made) { $r.G = 'odd'; $r.Why = 'it uses a function of Windows that is not known to be made for this step'; return $r }
        $r.G = 'listed'; $r.Why = 'a DLL of Windows'; return $r
    }
    if (-not $harmless -and $name -cmatch $script:Standard) { $r.G = 'odd'; $r.Why = 'it takes over something Windows judges itself'; return $r }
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

function Get-KeyText {
    param($E)
    return ('HKLM\SOFTWARE\' + $(if (Test-Same $E.View '32on64') { 'WOW6432Node\' } else { '' }) + 'Microsoft\Cryptography\' + (ConvertTo-PrintableText $E.Area) + '\' + (ConvertTo-PrintableText $E.Name))
}
function Get-Asked { param($E) return ((ConvertTo-PrintableText $E.Dll) + $(if ($E.Func) { ' ! ' + (ConvertTo-PrintableText $E.Func) } else { '' })) }
function Get-Bits { param($E) return $(if (Test-Same $E.View '64') { '64-bit programs' } else { '32-bit programs' }) }

# PURE but for the injected probe. $Entries: see Get-EntryGrade. $Unread: what
# could not be read. $Tests: @{ Program; Script } for Get-TestGrade.
# Returns @{ Lines; Hit; Odd; Gap }.
$script:Pairs = $null
$script:ByText = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
function Get-ProvVerdict {
    param($Entries, $Unread, $Tests, $Known, [string]$Root, [string[]]$Views, [scriptblock]$Facts)
    $out = New-Object System.Collections.ArrayList; $r = @{ Hit = $false; Odd = $false; Gap = $false }
    $gaps = New-Object System.Collections.ArrayList; foreach ($u in @($Unread)) { if ($u) { [void]$gaps.Add((ConvertTo-PrintableText $u)) } }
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

    # Entries first by the setting alone: while one judge is wrong, no
    # signature answer about another DLL is worth anything.
    $believe = (Test-Same $tp 'works')
    $sure = { param($p) @{ Place = 'local'; There = $true; State = 'valid'; Os = $true; Signer = '' } }
    $first = New-Object System.Collections.ArrayList
    foreach ($e in $all) {
        # By the text alone the same entry always gets the same grade, so it is
        # worked out once (the self-test asks this some 90,000 times).
        $t = [string]::Join("`n", @($Root, $e.View, $e.Area, $e.Name, $e.Dll, $e.Func, [string]$e.List, [string]$e.Extra))
        if (-not $script:ByText.ContainsKey($t)) { $script:ByText[$t] = Get-EntryGrade $e $Known $pairs $Root $sure $true }
        $g = $script:ByText[$t]; [void]$first.Add($g); if (Test-Same $g.G 'hit') { $believe = $false }
    }

    $hits = New-Object System.Collections.ArrayList; $odds = New-Object System.Collections.ArrayList; $listed = New-Object System.Collections.ArrayList
    $seen = New-Object 'System.Collections.Generic.HashSet[string]' ([StringComparer]::Ordinal)
    $files = New-Object 'System.Collections.Generic.Dictionary[string,string]' ([StringComparer]::Ordinal)
    for ($i = 0; $i -lt $all.Count; $i++) {
        $e = $all[$i]; $g = $first[$i]
        # A clean entry is clean by its text; every other is asked for again,
        # now with what is really on the disk.
        if (-not (Test-Same $g.G 'ok')) { $g = Get-EntryGrade $e $Known $pairs $Root $Facts $believe }
        # A list counts as there only while Windows' own DLL is on it.
        if ($g.Own -or -not $e.List) { [void]$seen.Add($e.View + '|' + (ConvertTo-PlainLower $e.Area) + '|' + (ConvertTo-PlainLower $e.Name)) }
        if ($g.Own -and $e.Dll) { $files[$g.Path] = '' }
        if (Test-Same $g.G 'ok') { continue }
        if (Test-Same $g.G 'hit') { [void]$hits.Add(@{ E = $e; R = $g }) }
        elseif (Test-Same $g.G 'odd') { [void]$odds.Add(@{ E = $e; R = $g }) }
        elseif (Test-Same $g.G 'listed') { [void]$listed.Add(@{ E = $e; R = $g }) }
        else { [void]$gaps.Add((Get-KeyText $e) + ': ' + $g.Why) }
    }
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
    # What must be there, and is not. An unread key is not a missing one.
    $fewer = New-Object System.Collections.ArrayList
    if (@($Unread | Where-Object { $_ }).Count -eq 0) {
        foreach ($v in $Views) {
            $gone = @($script:Needed | Where-Object { -not $seen.Contains($v + '|' + $_) })
            if ($gone.Count) { $r.Odd = $true; [void]$out.Add('[WARNING] ' + $gone.Count + ' of the entries Windows needs to judge signatures are missing, or no longer name Windows'' own DLL, for ' + (Get-Bits @{ View = $v }) + ', so Windows may not recognise signed files, or not notice a withdrawn certificate (T1553.003): ' + ($gone -join '; ')) }
            foreach ($k in $Known.Keys) {
                if ($seen.Contains($v + '|' + $k) -or (Test-OnList $k $gone) -or ((Test-Same $v '32on64') -and $k -cmatch $script:Only64)) { continue }
                [void]$fewer.Add($(if (Test-Same $v '64') { '' } else { '32-bit ' }) + $k.Replace('oid\encodingtype ', ''))
            }
        }
    }
    if ($fewer.Count) { [void]$out.Add('[INFO] ' + $fewer.Count + ' entries the measured Windows has are not on this PC. Another Windows version may not have them; if they were removed, Windows no longer judges those kinds of file: ' + (@($fewer | Sort-Object | Select-Object -First 12) -join '; ') + $(if ($fewer.Count -gt 12) { '; and ' + ($fewer.Count - 12) + ' more' } else { '' })) }
    # The DLLs themselves.
    $away = New-Object System.Collections.ArrayList
    if ($believe) {
        foreach ($p in @($files.Keys | Sort-Object)) {
            $f = & $Facts $p
            if ($false -eq $f.There) { [void]$away.Add($p); continue }
            if ($null -eq $f.There -or -not (Test-Same $f.Place 'local') -or (Test-Same $f.State 'unread') -or ($f.There -and (Test-Same $f.State 'valid') -and $null -eq $f.Os)) { [void]$gaps.Add($p + ': its signature could not be read'); continue }
            if ((Test-Same $f.State 'valid') -and $f.Os -eq $true) { continue }
            if ((Test-Same $f.State 'valid') -and $f.Signer -cmatch 'O=Microsoft Corporation(,|\z)') {
                $r.Odd = $true; [void]$out.Add('[WARNING] ' + $p + ' helps to judge signatures, and its signature says Microsoft, but Windows does not mark the file as its own (T1553.003).'); continue
            }
            $r.Hit = $true
            [void]$out.Add('[CRITICAL] ' + $p + ' helps to judge signatures for Windows, and the file is not Windows'' own: ' + $(if (Test-Same $f.State 'valid') { 'it is signed by ' + (ConvertTo-PrintableText $f.Signer) } else { 'it has no valid signature' }) + ' (T1553.003).')
        }
    }
    if ($r.Hit) {
        [void]$out.Add('[INFO] While this stands, no "validly signed" and no [OK] about a signature in this report can be relied on, in any section, and the same goes for other programs that ask Windows. Setting this up needs administrator rights, so treat this PC as compromised: stop using it for anything private, keep this report, and get help from someone you trust, or reinstall Windows from Microsoft''s own media. Do not delete or edit these entries by hand: with one gone, Windows stops recognising its own files.')
    } elseif ($r.Odd) {
        [void]$out.Add('[INFO] A security, signing or document product may add code here, and another Windows version may differ. If you do not recognise the DLL, ask the maker of the product it is installed with, and do not delete the entry by hand: with a wrong one gone, Windows can stop recognising its own files.')
    }
    if ($listed.Count) {
        $by = New-Object 'System.Collections.Generic.Dictionary[string,int]' ([StringComparer]::Ordinal)
        foreach ($l in $listed) {
            $t = (ConvertTo-PrintableText $l.E.Dll) + ' (' + $l.R.Why + $(if ((Test-Same $l.R.Why 'validly signed') -and $l.R.Signer) { ' by ' + (ConvertTo-PrintableText ($l.R.Signer -creplace '\A(CN="[^"]*"|CN=[^,]*).*\z', '$1')) } else { '' }) + ')'
            if ($by.ContainsKey($t)) { $by[$t]++ } else { $by[$t] = 1 }
        }
        [void]$out.Add('[INFO] Entries that a clean Windows was not measured to have (products add their own kinds of signed file; listed, not checked further): ' + (@($by.Keys | Sort-Object | ForEach-Object { $_ + ' x' + $by[$_] }) -join '; '))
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
        $at = [string]$todo.Pop(); $k = $null
        try {
            $k = $Hive.OpenSubKey($base + $at)
            if ($null -eq $k) { [void]$Unread.Add($View + ': ' + $at + ' (listed, but it does not open)'); continue }
            foreach ($c in $k.GetSubKeyNames()) { $todo.Push($at + '\' + $c) }
            $v = New-Object 'System.Collections.Generic.Dictionary[string,object]' ([StringComparer]::Ordinal)
            foreach ($n in $k.GetValueNames()) { $v[$n] = @{ Kind = [string]$k.GetValueKind($n); Data = $k.GetValue($n, $null, [Microsoft.Win32.RegistryValueOptions]::DoNotExpandEnvironmentNames) } }
            $cut = $at.LastIndexOf('\'); if ($cut -lt 0) { continue }
            foreach ($e in (ConvertTo-Entries $View $at.Substring(0, $cut) $at.Substring($cut + 1) $v)) { [void]$Into.Add($e) }
        } catch { [void]$Unread.Add($View + ': ' + $at + ' (' + (Get-Reason $_.Exception) + ')') }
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
                $w = [string]$s.Status
                $f.State = $(if (Test-Same $w 'Valid') { 'valid' } elseif (Test-OnList $w @('NotSigned', 'HashMismatch', 'NotTrusted')) { 'none' } else { 'strange' })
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
        } catch { $c.Error = $_.Exception.Message }
        finally { try { [IO.File]::Delete($tmp) } catch { $c.Left = $tmp } }
        return $c
    }
    return $null
}

# Live. The same for a signed script, in memory: nothing is written.
function Test-AlteredScript {
    param([string]$SysDir)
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
        } catch { $c.Error = $_.Exception.Message }
        return $c
    }
    return $null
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
    foreach ($q in @(@('a full path', 'C:\Windows\System32\wintrust.dll'), @('%SystemRoot%', '%SystemRoot%\system32\WINTRUST.dll'), @('forward slashes', 'C:/Windows/System32/wintrust.dll'), @('no extension', 'wintrust'))) {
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
    T 'a DLL of Windows made for this that the table does not know (a newer Windows): [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'a DLL of Windows\) x1') $w.Text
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
    T 'Windows refuses its own file (measured with FinalPolicy removed): a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'its own file reads "NotSupportedFileFormat"') $w.Text
    $w = TRun (TClean) @{ Program = @{ Own = 'Valid'; Altered = 'UnknownError'; Error = '' }; Script = (TGood).Script }
    T 'an altered program reads as something else: a WARNING' ($w.M -ceq 'odd') $w.Text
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
            if ($this.B -and $pa -ceq $this.B) { throw (New-Object Security.SecurityException 'no') }
            $k = New-Object PSObject -Property @{ Vals = $(if ($this.V.ContainsKey($pa)) { $this.V[$pa] } else { @{} }); Kids = $(if ($this.C.ContainsKey($pa)) { @($this.C[$pa].Keys) } else { @() }) }
            $k | Add-Member ScriptMethod GetSubKeyNames { return $this.Kids }
            $k | Add-Member ScriptMethod GetValueNames { return @($this.Vals.Keys) }
            $k | Add-Member ScriptMethod GetValueKind { param($n) return $this.Vals[$n].Kind }
            $k | Add-Member ScriptMethod GetValue { param($n, $d, $o) return ,$this.Vals[$n].Data }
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
        # A pretend registry of one key has no other branch; that is not a gap.
        $miss = @($un | Where-Object { $_ -cmatch ': (OID|Providers\\Trust) \(listed' }); foreach ($mi in $miss) { $un.Remove($mi) }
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
    $w = TWhole $tVp @{ 'Dll' = (TS '%SystemRoot%\System32\wintrust.dll' 'ExpandString'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a value with a variable in it is an ordinary kind: clean' ($w.M -ceq '') $w.Text
    $w = TWhole 'Providers\Trust\Usages\1.3.6.1.5.5.7.3.3' @{ 'DefaultId' = (TS '{00aac56b-cd44-11d0-8cc2-00c04fc295ee}') }
    T 'an identifier in small letters is the same identifier: clean' ($w.M -ceq '') $w.Text
    $w = TWhole $tVp @{ '' = (TS 'x'); 'Dll' = (TS 'WINTRUST.DLL'); 'FuncName' = (TS 'CryptSIPVerifyIndirectData') }
    T 'a key''s unnamed default value is not read by Windows: clean' ($w.M -ceq '') $w.Text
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
    # New entries that decide what is trusted.
    $tVs = 'OID\EncodingType 1\CryptDllVerifyEncodedSignature'; $tSha = '1.2.840.113549.1.1.11'
    $script:tDisk[('c:\windows\system32\ntdll.dll')] = TFile
    $w = TWhole ($tVs + '\' + $tSha) @{ 'Dll' = (TS $tNt); 'FuncName' = (TS 'DbgUiContinue') }
    T 'the check of an RSA signature handed to ntdll: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'CryptDllVerifyEncodedSignature') $w.Text
    $w = TWhole ($tVs + '\' + $tSha) @{ 'Dll' = (TS 'C:\Program Files\Validator\rev.dll'); 'FuncName' = (TS 'V') }
    T 'the same handed to a signed DLL of anyone: a WARNING' ($w.M -ceq 'odd' -and $w.Text -cmatch 'takes over something Windows judges itself') $w.Text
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
    T 'a new rule made of wintrust.dll''s own functions, each in its step: [INFO]' ($w.M -ceq '' -and $w.Text -cmatch 'x3') $w.Text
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
    foreach ($q in 'C:\Tools\a.dll', 'C:\PROGRA~3\x\a.dll', 'C:\Windows\Tracing\a.dll', 'C:\Windows\System32\Tasks\a.dll', 'C:\Windows\System32\spool\drivers\color\a.dll', 'C:\Program Files\..\Tools\a.dll', 'C:\Program Files\x\\a.dll', 'C:\Users\Public\a.dll') {
        $null = TClean; $script:tDisk[(Get-DllRef $q '64' $tWin).Path] = TFile 'valid' $false 'CN=V, O=V'
        $w = TRun (TAdd $q 'V'); T ('an added signed DLL at ' + $q + ': a WARNING') ($w.M -ceq 'odd' -and $w.Text -cmatch 'not in Program Files') $w.Text
    }
    foreach ($q in @('%ProgramFiles%\Vendor\sip.dll', ('C:\Program Files\Gl' + [char]0xFC + 'ck\SIP.dll'), 'C:\Program Files (x86)\Vendor\sip.dll', '%CommonProgramFiles%\Vendor\sip.dll')) {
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
    T 'or one nobody can vouch for: no CRITICAL' ($w.M -cnotmatch 'hit') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = (TGood).Script; Left = 'C:\T\dz_sigtest_x.tmp' }
    T 'a test copy that could not be deleted is said' ($w.Text -cmatch 'dz_sigtest_x\.tmp') $w.Text
    $w = TRun (TClean) @{ Program = (TGood).Program; Script = @{ Own = 'Valid'; Altered = ''; Error = 'held' } }
    T 'the script test failed: a gap, not "no script"' ($w.M -ceq 'gap' -and $w.Text -cmatch 'held') $w.Text
    $tc = TClean; $script:tDisk['c:\windows\system32\pwrshsip.dll'] = TFile 'strange' $true
    $w = TRun $tc; T 'a judge DLL whose signature makes no sense: CRITICAL' ($w.M -ceq 'hit') $w.Text
    $tEx = New-Object Exception 'a', (New-Object InvalidOperationException 'b', (New-Object UnauthorizedAccessException 'c'))
    T 'a reason is the innermost one' ((Get-Reason $tEx) -ceq 'UnauthorizedAccessException') (Get-Reason $tEx)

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
    T 'only the three functions that ask about a file open one (and Write-Marker its folder)' (($tUse -join ',') -ceq 'Get-DllFacts,Test-AlteredProgram,Test-AlteredScript,Write-Marker') ($tUse -join ',')
    $tOps = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.BinaryExpressionAst] -and [string]$n.Operator -cmatch '\AI(eq|ne|like|notlike|match|notmatch|contains|notcontains|in|notin|replace|split)\z' }, $true) | Where-Object { $_.Left.Extent.Text -cnotmatch 'Count|\.Os\z|tFail|Length|\.M\z|LASTEXITCODE|\.N\z|\$Bytes|\$gaps|Get-SignatureOffset|ToUInt16|\$n\z' -and $_.Right.Extent.Text -cnotmatch '\A"`r\?`n"\z|\A\$null\z' -and $_.Left.Extent.Text -cnotmatch '\A\$(null|false)\z' })
    $tCul = @($tAst.FindAll({ param($n) $n -is [Management.Automation.Language.MemberExpressionAst] -and [string]$n.Member.Extent.Text -cmatch '\A(Invariant|Current)Culture|IgnoreCase\z' -and [string]$n.Expression.Extent.Text -cmatch 'StringCompar' }, $true))
    T 'every comparison that names its rule says Ordinal' ($tCul.Count -eq 0) (@($tCul | ForEach-Object { $_.Extent.Text }) -join ' | ')
    T 'no text is compared by language rules' ($tOps.Count -eq 0) (@($tOps | ForEach-Object { $_.Extent.Text }) -join ' | ')

    if ($script:tFail) { '[FAIL] sig_provider_check self-test: ' + $script:tFail + ' case(s) failed.'; exit 1 }
    '[OK] sig_provider_check self-test passed.'
    exit 0
}

$why = ''; $v = $null
try {
    $sysDir = [Environment]::SystemDirectory; $rootDir = Split-Path -Parent $sysDir
    $views = $(if ([Environment]::Is64BitOperatingSystem) { @('64', '32on64') } else { @('32') })
    $entries = New-Object System.Collections.ArrayList; $unread = New-Object System.Collections.ArrayList
    foreach ($w in $views) {
        $h = [Microsoft.Win32.RegistryKey]::OpenBaseKey([Microsoft.Win32.RegistryHive]::LocalMachine, $(if (Test-Same $w '64') { [Microsoft.Win32.RegistryView]::Registry64 } else { [Microsoft.Win32.RegistryView]::Registry32 }))
        try { Read-Registrations $w $h $entries $unread } finally { $h.Close() }
    }
    $script:ProgramDirs = @(foreach ($d in 'ProgramFiles', 'ProgramFilesX86') { $q = [Environment]::GetFolderPath($d, 'DoNotVerify'); if ($q) { (ConvertTo-PlainLower $q).TrimEnd('\') } })
    if ($script:ProgramDirs.Count -eq 0) { throw 'Windows did not say where Program Files is' }
    Remove-OldCopies ([IO.Path]::GetTempPath())
    $tests = @{ Program = (Test-AlteredProgram $sysDir); Script = (Test-AlteredScript $sysDir); Left = '' }
    if ($tests.Program) { $tests.Left = $tests.Program.Left }
    $v = Get-ProvVerdict $entries $unread $tests (ConvertTo-KnownTable $script:KnownText) $rootDir $views { param($p) Get-DllFacts $p }
} catch { $v = $null; $why = ConvertTo-PrintableText $_.Exception.Message }
if ($null -eq $v -or @($v.Lines).Count -eq 0) {
    '[WARNING] Signature-judge check NOT performed -- the check failed before it produced a verdict (' + $why + ') (T1553.003).'
    $v = @{ Lines = @(); Hit = $false; Odd = $false; Gap = $true }
}
foreach ($l in $v.Lines) { $l }
try {
    if ($v.Hit) { Write-Marker -Name 'sigprov_hit' -Sev 'CRITICAL' }
    if ($v.Odd) { Write-Marker -Name 'sigprov_odd' -Sev 'WARNING' }
    if ($v.Gap) { Write-Marker -Name 'sigprov_gap' -Sev 'WARNING' }
    Write-Marker -Name 'sigprov_done' -Sev 'done'
} catch { ('sig_provider_check: the verdict above could not be saved for the bat (' + (ConvertTo-PrintableText $_.Exception.Message) + ').'); exit 1 }
exit 0
