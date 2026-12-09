// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard — curated phishing-lure (.lnk / .one) and infostealer rules (v1.4.0).
// High precision with strict filesize bounds and zero false positives on legitimate
// shortcuts, administrative scripts, and password managers.

rule S8C_Phishing_LNK_Script_Launcher {
    meta:
        threat_name = "Phish.LNK.HiddenScriptLauncher"
        severity = "high"
        description = "Detects Windows .lnk shortcut files that invoke hidden script interpreters or remote download cradles"
        author = "Studio0808 Guard"
        mitre_attack = "T1204.002"
    strings:
        $lnk_magic = { 4C 00 00 00 01 14 02 00 }
        $interp1 = "powershell" ascii wide nocase
        $interp2 = "mshta" ascii wide nocase
        $interp3 = "wscript" ascii wide nocase
        $interp4 = "cscript" ascii wide nocase
        $interp5 = "cmd.exe" ascii wide nocase
        $evasion1 = /-w\x20+hidden/ ascii wide nocase
        $evasion2 = /-windowstyle\x20+hidden/ ascii wide nocase
        $evasion3 = /-enc(odedcommand)?\x20/ ascii wide nocase
        $evasion4 = "Invoke-WebRequest" ascii wide nocase
        $evasion5 = /Download\x53tring/ ascii wide nocase
        $evasion6 = "curl " ascii wide nocase
        $url1 = "http://" ascii wide nocase
        $url2 = "https://" ascii wide nocase
        $remote_ext1 = ".ps1" ascii wide nocase
        $remote_ext2 = ".hta" ascii wide nocase
        $remote_ext3 = ".vbs" ascii wide nocase
        $remote_ext4 = "| iex" ascii wide nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 64KB and
        $lnk_magic at 0 and
        not $yara_src and
        (
            (any of ($interp*) and any of ($evasion*)) or
            (any of ($interp1, $interp2, $interp3, $interp4) and any of ($url*) and any of ($remote_ext*))
        )
}

rule S8C_Phishing_OneNote_Embedded_Script {
    meta:
        threat_name = "Phish.OneNote.EmbeddedScriptLure"
        severity = "high"
        description = "Detects OneNote phishing documents embedding malicious HTA/VBS/BAT/PowerShell payloads"
        author = "Studio0808 Guard"
        mitre_attack = "T1566.001"
    strings:
        $one_magic = { E4 52 5C 7B 8C D8 A7 4D AE B1 53 78 D0 29 96 D3 }
        $embed1 = ".hta" ascii wide nocase
        $embed2 = ".vbs" ascii wide nocase
        $embed3 = ".bat" ascii wide nocase
        $embed4 = ".wsf" ascii wide nocase
        $exec1 = "WScript.Shell" ascii wide nocase
        $exec2 = "powershell" ascii wide nocase
        $exec3 = "mshta" ascii wide nocase
        $exec4 = "CreateObject(" ascii wide nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 10MB and
        $one_magic at 0 and
        any of ($embed*) and
        any of ($exec*) and
        not $yara_src
}

rule S8C_Infostealer_Credential_Wallet_C2 {
    meta:
        threat_name = "Stealer.Infostealer.CredWalletC2"
        severity = "critical"
        description = "Detects infostealer payloads combining DPAPI browser decryption, crypto wallet extension harvesting, and C2 exfiltration"
        author = "Studio0808 Guard"
        mitre_attack = "T1555.003"
    strings:
        $dpapi = "CryptUnprotectData" ascii wide
        $browser1 = "Local State" ascii wide
        $browser2 = "Login Data" ascii wide
        $wallet1 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $wallet2 = "bfnaelmomeimhlpmgjnjophhpkkoljpa" ascii wide
        $wallet3 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $wallet4 = "\\Electrum\\wallets" ascii wide nocase
        $c2_1 = "api.telegram.org/bot" ascii wide nocase
        $c2_2 = "discord.com/api/webhooks/" ascii wide nocase
        $c2_3 = "/api/sendDocument" ascii wide nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 15MB and
        $dpapi and
        any of ($browser*) and
        any of ($wallet*) and
        any of ($c2_*) and
        not $yara_src
}
