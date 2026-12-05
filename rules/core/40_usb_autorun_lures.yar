// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard — curated USB removable-media worm & autorun lure rules.
// Designed for high precision and zero false positives on legitimate USB
// utilities, installer discs, and driver media.

rule S8C_USB_Autorun_Suspicious_Launch {
    meta:
        threat_name = "Worm.USB.AutorunSuspicious"
        severity = "high"
        description = "Detects autorun.inf files launching script interpreters, hidden shells, or hidden recycle-bin payloads"
        author = "Studio0808 Guard"
        mitre_attack = "T1091"
    strings:
        $hdr = "[autorun]" ascii nocase
        $act1 = "open=" ascii nocase
        $act2 = "shellexecute=" ascii nocase
        $act3 = "shell\\open\\command=" ascii nocase
        $sus1 = "wscript" ascii nocase
        $sus2 = "cscript" ascii nocase
        $sus3 = "mshta" ascii nocase
        $sus4 = "powershell" ascii nocase
        $sus5 = "cmd.exe" ascii nocase
        $sus6 = "rundll32" ascii nocase
        $sus7 = "RECYCLER\\" ascii nocase
        $sus8 = "$RECYCLE.BIN\\" ascii nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 64KB and
        $hdr and
        any of ($act*) and
        any of ($sus*) and
        not $yara_src
}

rule S8C_USB_Shortcut_Worm_Script {
    meta:
        threat_name = "Worm.USB.ShortcutDropper"
        severity = "high"
        description = "Detects USB shortcut worm scripts that enumerate removable drives and hide folders or drop autorun.inf"
        author = "Studio0808 Guard"
        mitre_attack = "T1091"
    strings:
        $drv1 = "DriveType = 1" ascii nocase
        $drv2 = "DriveType=1" ascii nocase
        $drv3 = "DRIVE_REMOVABLE" ascii nocase
        $drv4 = ".Drives" ascii nocase
        $lure1 = "CreateShortcut" ascii nocase
        $lure2 = "autorun.inf" ascii nocase
        $hide1 = "attrib +h +s" ascii nocase
        $hide2 = "attrib -a +s +h" ascii nocase
        $hide3 = ".Attributes = 2" ascii nocase
        $hide4 = ".Attributes = 6" ascii nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 256KB and
        any of ($drv*) and
        any of ($lure*) and
        any of ($hide*) and
        not $yara_src
}
