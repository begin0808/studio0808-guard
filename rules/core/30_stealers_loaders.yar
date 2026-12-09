// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard curated core rules (FC-12) — information stealers and loaders.
//
// Precision policy: stealers are only flagged when browser-credential harvesting,
// crypto-wallet harvesting AND a chat-platform exfiltration channel all appear
// together; loaders only when the full process-hollowing API chain appears in an
// unsigned PE. Legitimate password managers, backup tools and debuggers do not
// combine these groups.

import "pe"

rule S8C_Stealer_Browser_Wallet_Chat_Exfil {
    meta:
        threat_name = "Stealer.Generic.BrowserWalletExfil"
        severity = "critical"
        description = "Harvests browser credential stores and crypto wallets and exfiltrates through a Telegram bot or Discord webhook"
        author = "Studio0808 Guard"
        mitre_attack = "T1555.003, T1005, T1567"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $cred1 = "\\Google\\Chrome\\User Data" ascii wide nocase
        $cred2 = "\\Microsoft\\Edge\\User Data" ascii wide nocase
        $cred3 = "\\BraveSoftware\\Brave-Browser\\User Data" ascii wide nocase
        $cred4 = "\\Mozilla\\Firefox\\Profiles" ascii wide nocase
        $cred5 = "Login Data" ascii wide
        $cred6 = "logins.json" ascii wide nocase
        $cred7 = "key4.db" ascii wide nocase

        $wal1 = "wallet.dat" ascii wide nocase
        $wal2 = "\\Exodus\\exodus.wallet" ascii wide nocase
        $wal3 = "\\Electrum\\wallets" ascii wide nocase
        $wal4 = "nkbihfbeogaeaoehlefnkodbefgpgknn" ascii wide
        $wal5 = "\\Telegram Desktop\\tdata" ascii wide nocase

        $exf1 = "api.telegram.org/bot" ascii wide nocase
        $exf2 = "discord.com/api/webhooks/" ascii wide nocase
        $exf3 = "discordapp.com/api/webhooks/" ascii wide nocase
    condition:
        filesize < 30MB and not $yara_src and
        3 of ($cred*) and 1 of ($wal*) and 1 of ($exf*)
}

rule S8C_Loader_Unsigned_Process_Hollowing {
    meta:
        threat_name = "Trojan.Loader.ProcessHollowing"
        severity = "high"
        description = "Unsigned PE carrying the complete process-hollowing chain: suspended process, section unmap, remote write, context hijack, resume"
        author = "Studio0808 Guard"
        mitre_attack = "T1055.012"
    strings:
        $create1 = "CreateProcessA" ascii wide
        $create2 = "CreateProcessW" ascii wide
        $unmap1 = "NtUnmapViewOfSection" ascii wide
        $unmap2 = "ZwUnmapViewOfSection" ascii wide
        $write = "WriteProcessMemory" ascii wide
        $ctx1 = "SetThreadContext" ascii wide
        $ctx2 = "Wow64SetThreadContext" ascii wide
        $resume = "ResumeThread" ascii wide

        // Exclude POSIX fork() emulation runtimes (e.g. GNU/Red Hat Cygwin, MSYS2)
        // that legitimately emulate POSIX fork() via suspended CreateProcess + section unmap.
        $posix1 = "cygwin1.dll" ascii wide nocase
        $posix2 = "msys-2.0.dll" ascii wide nocase
        $posix3 = "cygwin_internal" ascii
    condition:
        uint16(0) == 0x5A4D and filesize < 5MB and
        pe.number_of_signatures == 0 and
        pe.number_of_exports < 20 and
        not any of ($posix*) and
        1 of ($create*) and 1 of ($unmap*) and $write and 1 of ($ctx*) and $resume
}
