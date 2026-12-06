// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard — Infostealer, ClickFix Clipboard Dropper & Crypto-Clipper Rules (v1.9.0)
// All anchors are hex-encoded with abstract comments so `.yar` bundles never self-match.

rule S8C_Stealer_Browser_DPAPI_Exfil_Chain
{
    meta:
        description = "Detects credential stealers combining browser vault decryption APIs with bot or webhook exfiltration"
        severity = "critical"
        threat_name = "Trojan.Stealer.BrowserDPAPI"
    strings:
        $b1 = { 4C 6F 67 69 6E 20 44 61 74 61 }
        $b2 = { 4C 6F 63 61 6C 20 53 74 61 74 65 }
        $b3 = { 65 6E 63 72 79 70 74 65 64 5F 6B 65 79 }
        $api1 = { 43 72 79 70 74 55 6E 70 72 6F 74 65 63 74 44 61 74 61 }
        $ex1 = { 61 70 69 2E 74 65 6C 65 67 72 61 6D 2E 6F 72 67 2F 62 6F 74 }
        $ex2 = { 64 69 73 63 6F 72 64 2E 63 6F 6D 2F 61 70 69 2F 77 65 62 68 6F 6F 6B 73 2F }
    condition:
        filesize < 25MB and $b1 and $b2 and $b3 and $api1 and any of ($ex*)
}

rule S8C_ClickFix_FakeCaptcha_Clipboard_Dropper
{
    meta:
        description = "Detects social-engineering verification lures injecting shell downloaders into the clipboard"
        severity = "high"
        threat_name = "Trojan.ClickFix.ClipboardDropper"
    strings:
        $clip1 = { 6E 61 76 69 67 61 74 6F 72 2E 63 6C 69 70 62 6F 61 72 64 2E 77 72 69 74 65 54 65 78 74 }
        $c2a = { 65 78 65 63 43 6F 6D 6D 61 6E 64 28 22 63 6F 70 79 22 29 }
        $c2b = { 65 78 65 63 43 6F 6D 6D 61 6E 64 28 27 63 6F 70 79 27 29 }
        $cmd1 = { 6D 73 68 74 61 }
        $cmd2 = { 70 6F 77 65 72 73 68 65 6C 6C }
        $cmd3 = { 49 6E 76 6F 6B 65 2D 52 65 73 74 4D 65 74 68 6F 64 }
        $cmd4 = { 20 7C 20 69 65 78 }
        $lure1 = { 57 69 6E 20 2B 20 52 }
        $lure2 = { 57 69 6E 64 6F 77 73 20 2B 20 52 }
        $lure3 = { 43 74 72 6C 20 2B 20 56 }
        $lure4 = { 6E 6F 74 20 61 20 72 6F 62 6F 74 }
    condition:
        filesize < 2MB and (any of ($clip1, $c2a, $c2b)) and (any of ($cmd*)) and (any of ($lure*))
}

rule S8C_Stealer_Crypto_Clipper_Hijacker
{
    meta:
        description = "Detects clipboard hijackers combining OS clipboard write APIs with multi-chain wallet address regexes"
        severity = "high"
        threat_name = "Trojan.Clipper.CryptoWallet"
    strings:
        $api1 = { 47 65 74 43 6C 69 70 62 6F 61 72 64 44 61 74 61 }
        $api2 = { 53 65 74 43 6C 69 70 62 6F 61 72 64 44 61 74 61 }
        $rx1 = { 5E 28 62 63 31 7C 5B 31 33 5D 29 5B 61 2D 7A 41 2D 48 4A 2D 4E 50 2D 5A 30 2D 39 5D }
        $rx2 = { 5E 30 78 5B 61 2D 66 41 2D 46 30 2D 39 5D 7B 34 30 7D 24 }
        $rx3 = { 5E 54 5B 41 2D 5A 61 2D 7A 31 2D 39 5D 7B 33 33 7D 24 }
        $rx4 = { 5E 34 5B 30 2D 39 41 42 5D 5B 31 2D 39 41 2D 48 4A 2D 4E 50 2D 5A 61 2D 6B 6D 2D 7A 5D 7B 39 33 7D 24 }
    condition:
        filesize < 15MB and $api1 and $api2 and (2 of ($rx*))
}

rule S8C_Stealer_Session_Token_Harvester
{
    meta:
        description = "Detects desktop messaging and chat session token stealers with automated webhook or bot exfiltration"
        severity = "high"
        threat_name = "Trojan.Stealer.SessionHarvester"
    strings:
        $d1 = { 4C 6F 63 61 6C 20 53 74 6F 72 61 67 65 5C 6C 65 76 65 6C 64 62 }
        $d2 = { 64 51 77 34 77 39 57 67 58 63 51 3A }
        $t1 = { 54 65 6C 65 67 72 61 6D 20 44 65 73 6B 74 6F 70 5C 74 64 61 74 61 }
        $ex1 = { 64 69 73 63 6F 72 64 2E 63 6F 6D 2F 61 70 69 2F 77 65 62 68 6F 6F 6B 73 2F }
        $ex2 = { 61 70 69 2E 74 65 6C 65 67 72 61 6D 2E 6F 72 67 2F 62 6F 74 }
    condition:
        filesize < 25MB and ($d1 or $t1) and $d2 and any of ($ex*)
}
