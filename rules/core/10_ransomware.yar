// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard curated core rules (FC-12) — ransomware notes and
// pre-encryption recovery inhibition (MITRE ATT&CK T1490).
//
// Precision policy: every rule requires several independent indicator groups,
// a tight `filesize` bound, and the `$yara_src` guard so a persisted copy of
// this rule source (e.g. `<data-dir>/updater/rules.yar`) never detects itself.

rule S8C_Ransom_Note_Double_Extortion {
    meta:
        threat_name = "Ransom.Note.DoubleExtortion"
        severity = "high"
        description = "Small ransom note combining an encryption claim, a data-leak extortion threat and a Tor/anonymous contact channel"
        author = "Studio0808 Guard"
        mitre_attack = "T1486, T1657"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $enc1 = "files have been encrypted" ascii wide nocase
        $enc2 = "files are encrypted" ascii wide nocase
        $enc3 = "data has been encrypted" ascii wide nocase
        $enc4 = "servers have been encrypted" ascii wide nocase

        $leak1 = "will be published" ascii wide nocase
        $leak2 = "leak site" ascii wide nocase
        $leak3 = "publish your data" ascii wide nocase
        $leak4 = "sell your data" ascii wide nocase
        $leak5 = "have been exfiltrated" ascii wide nocase

        $chan1 = /[a-z2-7]{56}\.onion/ ascii wide nocase
        $chan2 = "tor browser" ascii wide nocase
        $chan3 = "torproject.org" ascii wide nocase
    condition:
        filesize < 64KB and not $yara_src and
        1 of ($enc*) and 1 of ($leak*) and 1 of ($chan*)
}

rule S8C_Ransom_Recovery_Inhibition_Commands {
    meta:
        threat_name = "Ransom.Generic.RecoveryInhibitor"
        severity = "high"
        description = "Shadow-copy deletion combined with boot-recovery or backup-catalog destruction, the classic ransomware pre-encryption sequence"
        author = "Studio0808 Guard"
        mitre_attack = "T1490"
    strings:
        $yara_src = /threat_name\s*=\s*"/ ascii

        $vss1 = /vssadmin(\.exe)?\s+delete\s+shadows/ ascii wide nocase
        $vss2 = /shadowcopy\s+delete/ ascii wide nocase
        $vss3 = /Get-WmiObject\s+Win32_Shadowcopy\s*\|\s*Remove-WmiObject/ ascii wide nocase

        $boot1 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+recoveryenabled\s+no/ ascii wide nocase
        $boot2 = /bcdedit(\.exe)?\s+\/set\s+\{default\}\s+bootstatuspolicy\s+ignoreallfailures/ ascii wide nocase
        $bkp1 = /wbadmin(\.exe)?\s+delete\s+(catalog|systemstatebackup)/ ascii wide nocase
    condition:
        filesize < 20MB and not $yara_src and
        1 of ($vss*) and 1 of ($boot*, $bkp*)
}
