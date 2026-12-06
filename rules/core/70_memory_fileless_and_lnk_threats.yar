// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard — In-Memory Fileless Malware, Reflective Loaders & Weaponized LNK Rules (v1.7.0)
// All in-memory anchors are hex-encoded with abstract comments so `.yar` bundles never self-match.

rule S8C_Mem_Reflective_DLL_Loader_Indicators
{
    meta:
        description = "Detects reflective DLL loader export and memory injection API chain"
        severity = "high"
        threat_name = "Memory.ReflectiveLoader.Generic"
    strings:
        $export1 = { 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }
        $export2 = { 5F 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 40 34 }
        $api1 = { 4E 74 41 6C 6C 6F 63 61 74 65 56 69 72 74 75 61 6C 4D 65 6D 6F 72 79 }
        $api2 = { 4E 74 50 72 6F 74 65 63 74 56 69 72 74 75 61 6C 4D 65 6D 6F 72 79 }
        $api3 = { 4E 74 43 72 65 61 74 65 54 68 72 65 61 64 45 78 }
        $api4 = { 52 74 6C 43 72 65 61 74 65 55 73 65 72 54 68 72 65 61 64 }
    condition:
        (any of ($export*)) and (2 of ($api*))
}

rule S8C_Mem_CobaltStrike_Beacon_Config_Artifacts
{
    meta:
        description = "Detects Cobalt Strike Beacon default reflective DLL and pipe artifacts in memory"
        severity = "critical"
        threat_name = "Memory.CobaltStrike.Beacon"
    strings:
        $s1 = { 62 65 61 63 6F 6E 2E 64 6C 6C }
        $s2 = { 62 65 61 63 6F 6E 2E 78 36 34 2E 64 6C 6C }
        $s3 = { 25 73 20 61 73 20 25 73 5C 25 73 3A 20 25 64 }
        $s4 = { 5C 5C 2E 5C 70 69 70 65 5C 6D 73 61 67 65 6E 74 5F }
        $s5 = { 52 65 66 6C 65 63 74 69 76 65 4C 6F 61 64 65 72 }
        $s6 = { 49 45 58 20 28 4E 65 77 2D 4F 62 6A 65 63 74 20 4E 65 74 2E 57 65 62 63 6C 69 65 6E 74 29 2E 44 6F 77 6E 6C 6F 61 64 53 74 72 69 6E 67 28 27 68 74 74 70 3A 2F 2F 31 32 37 2E 30 2E 30 2E 31 3A }
    condition:
        $s6 or (any of ($s1, $s2) and ($s3 or $s4 or $s5))
}

rule S8C_Mem_AMSI_ETW_Bypass_Patch_Bundle
{
    meta:
        description = "Detects in-memory AMSI and ETW bypass loaders combining scan buffer and trace event patching"
        severity = "high"
        threat_name = "Memory.Evasion.AmsiEtwPatch"
    strings:
        $amsi1 = { 41 6D 73 69 53 63 61 6E 42 75 66 66 65 72 }
        $amsi2 = { 61 6D 73 69 2E 64 6C 6C }
        $etw1 = { 45 74 77 45 76 65 6E 74 57 72 69 74 65 }
        $etw2 = { 4E 74 54 72 61 63 65 45 76 65 6E 74 }
        $vp = { 56 69 72 74 75 61 6C 50 72 6F 74 65 63 74 }
        $patch1 = { B8 57 00 07 80 C3 }
        $patch2 = { 31 C0 C3 90 }
    condition:
        ($amsi1 and $amsi2 and ($etw1 or $etw2) and $vp) and (any of ($patch*))
}

rule S8C_Mem_Mimikatz_Credential_Dumper_Core
{
    meta:
        description = "Detects Mimikatz in-memory credential dumping commands and LSASS module markers"
        severity = "critical"
        threat_name = "Memory.HackTool.Mimikatz"
    strings:
        $m1 = { 73 65 6B 75 72 6C 73 61 3A 3A 6C 6F 67 6F 6E 70 61 73 73 77 6F 72 64 73 }
        $m2 = { 6C 73 61 64 75 6D 70 3A 3A 64 63 73 79 6E 63 }
        $m3 = { 70 72 69 76 69 6C 65 67 65 3A 3A 64 65 62 75 67 }
        $m4 = { 67 65 6E 74 69 6C 6B 69 77 69 }
        $m5 = { 64 70 61 70 69 3A 3A 63 68 72 6F 6D 65 }
    condition:
        2 of ($m*)
}

rule S8C_Lure_LNK_Weaponized_Mshta_Or_PowerShell
{
    meta:
        description = "Detects Windows .lnk shortcut files embedding weaponized mshta or encoded PowerShell payloads"
        severity = "high"
        threat_name = "Lure.LNK.WeaponizedDropper"
    strings:
        $lnk_hdr = { 4C 00 00 00 01 14 02 00 }
        $ps1 = "powershell" ascii wide nocase
        $enc1 = "-enc" ascii wide nocase
        $enc2 = "frombase64string" ascii wide nocase
        $enc3 = "downloadstring" ascii wide nocase
        $mshta = "mshta" ascii wide nocase
        $http = "http" ascii wide nocase
    condition:
        $lnk_hdr at 0 and (($ps1 and any of ($enc*)) or ($mshta and $http))
}
