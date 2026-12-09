// SPDX-License-Identifier: MPL-2.0
//
// Studio0808 Guard — curated Office macro / PDF exploit / HTML smuggling rules (v1.5.0).
// High precision, bounded filesize, zero false positives on benign documents and web pages.

rule S8C_Phishing_HTML_Smuggling_Blob_ISO {
    meta:
        threat_name = "Phish.HTML.SmugglingPayload"
        severity = "high"
        description = "Detects HTML smuggling attachments reconstructing ISO/ZIP/EXE blobs client-side from Base64 and auto-triggering download"
        author = "Studio0808 Guard"
        mitre_attack = "T1027.006"
    strings:
        // Require a genuine HTML document header near offset 0 so standalone JS
        // bundles (e.g. Adobe Acrobat dc-core.js) that embed "<script" strings never match.
        $doc1 = "<!doctype html" ascii nocase
        $doc2 = "<html" ascii nocase
        $script = "<script" ascii nocase
        $b64 = "atob(" ascii
        $blob = "new Blob(" ascii
        $url = "createObjectURL(" ascii
        $dl1 = ".download" ascii
        $dl2 = "msSaveOrOpenBlob" ascii
        $ext1 = ".iso" ascii nocase
        $ext2 = ".zip" ascii nocase
        $ext3 = ".exe" ascii nocase
        $ext4 = ".lnk" ascii nocase
        $ext5 = ".img" ascii nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 5MB and
        any of ($doc*) in (0..512) and
        $script and
        $b64 and
        $blob and
        ($url or $dl2) and
        $dl1 and
        any of ($ext*) and
        not $yara_src
}

rule S8C_Office_RTF_Equation_Exploit_Lure {
    meta:
        threat_name = "Exploit.RTF.EquationEditorLure"
        severity = "critical"
        description = "Detects weaponized RTF phishing documents embedding Equation.3 / OLE2Link exploit objects"
        author = "Studio0808 Guard"
        mitre_attack = "T1203"
    strings:
        $rtf = "{\\rtf" ascii nocase
        $obj = "\\objdata" ascii nocase
        $clsid1 = "02ce020000000000c000000000000046" ascii nocase
        $clsid2 = "0003000c00000000c000000000000046" ascii nocase
        $eq = "Equation.3" ascii nocase
        $olelink = "OLE2Link" ascii nocase
        $yara_src = /threat_name\s*=\s*"/ ascii
    condition:
        filesize < 5MB and
        $rtf at 0 and
        $obj and
        any of ($clsid*, $eq, $olelink) and
        not $yara_src
}
