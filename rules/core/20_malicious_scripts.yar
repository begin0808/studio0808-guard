// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard curated core rules (FC-12) — malicious / obfuscated scripts.
//
// Precision policy: a capability alone (download, save, execute) is never enough —
// each rule also requires an obfuscation or in-memory-execution indicator, which
// legitimate administrative scripts almost never combine. PE files are excluded
// (`uint16(0) != 0x5A4D`) because these rules target script droppers only.

rule S8C_Script_VBS_JS_Obfuscated_Dropper {
    meta:
        threat_name = "Trojan.Script.ObfuscatedDropper"
        severity = "high"
        description = "VBScript/JScript that downloads over XMLHTTP, writes the payload with ADODB.Stream, launches it, and is obfuscated"
        author = "Studio0808 Guard"
        mitre_attack = "T1059.005, T1059.007, T1105, T1027"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $http1 = "MSXML2.XMLHTTP" ascii wide nocase
        $http2 = "MSXML2.ServerXMLHTTP" ascii wide nocase
        $http3 = "WinHttp.WinHttpRequest" ascii wide nocase

        $stream = "ADODB.Stream" ascii wide nocase
        $save = "SaveToFile" ascii wide nocase

        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = "Shell.Application" ascii wide nocase

        $chr = /chrw?\(\s*\d{2,3}\s*\)/ ascii wide nocase
        $obf1 = "StrReverse(" ascii wide nocase
        $obf2 = "ExecuteGlobal" ascii wide nocase
        $obf3 = "fromCharCode" ascii wide nocase
        $obf4 = "eval(" ascii wide nocase
    condition:
        filesize < 1MB and uint16(0) != 0x5A4D and not $yara_src and
        1 of ($http*) and $stream and $save and 1 of ($exec*) and
        (#chr > 20 or 1 of ($obf*))
}

rule S8C_PowerShell_Reflective_Assembly_Loader {
    meta:
        threat_name = "Trojan.PowerShell.ReflectiveLoader"
        severity = "high"
        description = "PowerShell that decodes a Base64 .NET assembly, loads it reflectively and invokes its entry point (fileless execution)"
        author = "Studio0808 Guard"
        mitre_attack = "T1059.001, T1620, T1027"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $load = /Reflection\.Assembly\]\s*::\s*Load\s*\(/ ascii wide nocase
        $b64 = "FromBase64String" ascii wide nocase

        $ep = /\.EntryPoint\s*\.\s*Invoke\s*\(/ ascii wide nocase
        $gz1 = "IO.Compression.GzipStream" ascii wide nocase
        $gz2 = "IO.Compression.DeflateStream" ascii wide nocase
        $hid1 = /-w(indowstyle)?\s+hidden/ ascii wide nocase
        $hid2 = /-nop(rofile)?\s/ ascii wide nocase
    condition:
        filesize < 5MB and uint16(0) != 0x5A4D and not $yara_src and
        $load and $b64 and ($ep or (1 of ($gz*) and 1 of ($hid*)))
}

rule S8C_HTA_Encoded_PowerShell_Launcher {
    meta:
        threat_name = "Trojan.HTA.PowerShellLauncher"
        severity = "high"
        description = "HTML Application that spawns a hidden, encoded PowerShell command (common phishing first stage)"
        author = "Studio0808 Guard"
        mitre_attack = "T1218.005, T1059.001"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $hta = "<hta:application" ascii wide nocase
        $ps = "powershell" ascii wide nocase
        $enc1 = /\s-e(nc|ncodedcommand)?\s+[A-Za-z0-9+\/]{40,}={0,2}/ ascii wide nocase
        $enc2 = "FromBase64String" ascii wide nocase
        $hid = /-w(indowstyle)?\s+hidden/ ascii wide nocase
    condition:
        filesize < 1MB and uint16(0) != 0x5A4D and not $yara_src and
        $hta and $ps and 1 of ($enc*) and $hid
}
