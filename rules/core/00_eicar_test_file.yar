// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard curated core rules (FC-12) — EICAR anti-malware test file.
//
// Red Line 5: the EICAR pattern is written ONLY as two hex-byte sequences, never as
// plaintext, so this file is never quarantined by the developer's host antivirus.
//
// Same detection logic as the engine's built-in `S8_EICAR_Standard_Test_File`, under
// a distinct identifier, so a signed bundle stays self-sufficient even when a client
// runs with `include_builtin_yara = false`.

rule S8C_EICAR_Test_File {
    meta:
        threat_name = "EICAR-Test-File"
        severity = "critical"
        description = "Standard 68-byte EICAR anti-malware test file (optional trailing whitespace up to 128 bytes)"
        author = "Studio0808 Guard"
        reference = "https://www.eicar.org/download-anti-malware-testfile/"
    strings:
        $part1 = { 58 35 4F 21 50 25 40 41 50 5B 34 5C 50 5A 58 35 34 28 50 5E 29 37 43 43 29 37 7D }
        $part2 = { 24 45 49 43 41 52 2D 53 54 41 4E 44 41 52 44 2D 41 4E 54 49 56 49 52 55 53 2D 54 45 53 54 2D 46 49 4C 45 21 24 48 2B 48 2A }
    condition:
        filesize >= 68 and filesize <= 128 and $part1 at 0 and $part2 at 27
}
