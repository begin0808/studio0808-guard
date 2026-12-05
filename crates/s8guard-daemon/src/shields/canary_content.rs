// SPDX-License-Identifier: MPL-2.0

//! Ransomware canary decoy content (platform independent).
//!
//! Each decoy is a *structurally valid* office file so that ransomware which
//! filters by magic bytes still selects it:
//! * `.xlsx` / `.docx`: minimal Office Open XML ZIP packages,
//! * `.pdf`: a single-page PDF 1.4 with a correct cross-reference table,
//! * `.txt`: a plain README that explains the decoys to the user.
//!
//! Every deployment embeds a fresh random 256-bit marker
//! (`S8CANARY-<64 hex>`) so the expected SHA-256 of each decoy is unique and
//! unpredictable, and every file states clearly that it is a Studio0808 Guard
//! anti-ransomware decoy. File names start with `!00_` so they sort first in
//! directory enumeration, and all contain [`CANARY_NAME_MARKER`].

use std::io::{Cursor, Write};
use std::path::PathBuf;

use chrono::{DateTime, Utc};
use s8guard_types::S8Error;
use serde::{Deserialize, Serialize};
use uuid::Uuid;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

/// Substring present in every decoy file name (case-insensitive match).
pub const CANARY_NAME_MARKER: &str = "s8canary";

/// Format version of the persisted canary manifest.
pub const CANARY_MANIFEST_VERSION: u32 = 1;

/// Decoy document format.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CanaryKind {
    /// Office Open XML spreadsheet.
    Xlsx,
    /// Office Open XML word-processing document.
    Docx,
    /// Portable Document Format.
    Pdf,
    /// Plain-text README describing the decoys.
    Text,
}

/// One decoy file deployed into every protected folder.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct CanarySpec {
    /// File name (sorts first, contains [`CANARY_NAME_MARKER`]).
    pub file_name: &'static str,
    /// Content format.
    pub kind: CanaryKind,
}

/// The decoy set deployed into each protected folder.
pub const CANARY_SPECS: &[CanarySpec] = &[
    CanarySpec {
        file_name: "!00_Financial_Backup_2026_s8canary.xlsx",
        kind: CanaryKind::Xlsx,
    },
    CanarySpec {
        file_name: "!00_Payroll_Contracts_s8canary.docx",
        kind: CanaryKind::Docx,
    },
    CanarySpec {
        file_name: "!00_Tax_Return_Scan_s8canary.pdf",
        kind: CanaryKind::Pdf,
    },
    CanarySpec {
        file_name: "!00_README_Studio0808_Guard_Decoy_s8canary.txt",
        kind: CanaryKind::Text,
    },
];

/// Persisted record of deployed decoys, used for clean removal after a
/// restart, crash or uninstall.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryManifest {
    /// Manifest format version.
    pub version: u32,
    /// When the decoys were deployed.
    pub deployed_at: DateTime<Utc>,
    /// Deployed decoy files.
    pub files: Vec<CanaryManifestEntry>,
}

/// One deployed decoy in a [`CanaryManifest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CanaryManifestEntry {
    /// Absolute path of the decoy.
    pub path: PathBuf,
    /// Lower-case hex SHA-256 of the deployed content.
    pub sha256: String,
}

/// Returns the decoy spec whose file name equals `name` (case-insensitive).
#[must_use]
pub fn canary_spec_for_name(name: &str) -> Option<&'static CanarySpec> {
    CANARY_SPECS
        .iter()
        .find(|spec| spec.file_name.eq_ignore_ascii_case(name))
}

/// `true` if `name` is exactly one of the decoy file names.
#[must_use]
pub fn is_canary_file_name(name: &str) -> bool {
    canary_spec_for_name(name).is_some()
}

/// `true` if `name` is *derived* from a decoy name but not a decoy itself,
/// e.g. `!00_Financial_Backup_2026_s8canary.xlsx.locked` written by
/// ransomware that renames or re-creates encrypted copies.
#[must_use]
pub fn is_canary_derivative_name(name: &str) -> bool {
    let lower = name.to_ascii_lowercase();
    lower.contains(CANARY_NAME_MARKER) && !is_canary_file_name(name)
}

/// A fresh 256-bit random marker (64 lower-case hex characters).
#[must_use]
pub fn generate_canary_token() -> String {
    format!("{}{}", Uuid::new_v4().simple(), Uuid::new_v4().simple())
}

/// Builds the bytes of a decoy of `kind` carrying `token`.
///
/// # Errors
/// [`S8Error::Engine`] if the OOXML package cannot be assembled.
pub fn build_canary_bytes(kind: CanaryKind, token: &str) -> Result<Vec<u8>, S8Error> {
    match kind {
        CanaryKind::Xlsx => build_xlsx(token),
        CanaryKind::Docx => build_docx(token),
        CanaryKind::Pdf => Ok(build_pdf(token)),
        CanaryKind::Text => Ok(build_readme(token).into_bytes()),
    }
}

const NOTICE: &str = "Studio0808 Guard anti-ransomware decoy file. Do not edit, rename or delete. \
Any modification is treated as ransomware activity and the responsible process may be frozen. \
Turn off the Canary Shield in Studio0808 Guard to remove these decoys.";

fn marker(token: &str) -> String {
    format!("S8CANARY-{token}")
}

fn zip_package(parts: &[(&str, String)], token: &str) -> Result<Vec<u8>, S8Error> {
    let mut writer = ZipWriter::new(Cursor::new(Vec::new()));
    let mut options = SimpleFileOptions::default().compression_method(CompressionMethod::Stored);
    if let Ok(ts) = zip::DateTime::from_date_and_time(2026, 1, 15, 9, 30, 0) {
        options = options.last_modified_time(ts);
    }
    for (name, body) in parts {
        writer
            .start_file(*name, options)
            .map_err(|err| S8Error::Engine(format!("canary OOXML part {name}: {err}")))?;
        writer
            .write_all(body.as_bytes())
            .map_err(|err| S8Error::Engine(format!("canary OOXML part {name}: {err}")))?;
    }
    writer
        .set_comment(marker(token))
        .map_err(|err| S8Error::Engine(format!("canary OOXML comment: {err}")))?;
    let cursor = writer
        .finish()
        .map_err(|err| S8Error::Engine(format!("canary OOXML package: {err}")))?;
    Ok(cursor.into_inner())
}

const XML_DECL: &str = r#"<?xml version="1.0" encoding="UTF-8" standalone="yes"?>"#;
const RELS_NS: &str = "http://schemas.openxmlformats.org/package/2006/relationships";
const OFFICE_DOC_REL: &str =
    "http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument";

fn build_xlsx(token: &str) -> Result<Vec<u8>, S8Error> {
    let content_types = format!(
        "{XML_DECL}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/xl/workbook.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml\"/>\
<Override PartName=\"/xl/worksheets/sheet1.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml\"/>\
</Types>"
    );
    let root_rels = format!(
        "{XML_DECL}<Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"{OFFICE_DOC_REL}\" Target=\"xl/workbook.xml\"/></Relationships>"
    );
    let workbook = format!(
        "{XML_DECL}<workbook xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\" \
xmlns:r=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships\">\
<sheets><sheet name=\"FY2026\" sheetId=\"1\" r:id=\"rId1\"/></sheets></workbook>"
    );
    let workbook_rels = format!(
        "{XML_DECL}<Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"http://schemas.openxmlformats.org/officeDocument/2006/relationships/worksheet\" \
Target=\"worksheets/sheet1.xml\"/></Relationships>"
    );
    let sheet = format!(
        "{XML_DECL}<worksheet xmlns=\"http://schemas.openxmlformats.org/spreadsheetml/2006/main\"><sheetData>\
<row r=\"1\"><c r=\"A1\" t=\"inlineStr\"><is><t>{NOTICE}</t></is></c></row>\
<row r=\"2\"><c r=\"A2\" t=\"inlineStr\"><is><t>{}</t></is></c></row>\
<row r=\"3\"><c r=\"A3\" t=\"inlineStr\"><is><t>Quarterly balance</t></is></c><c r=\"B3\"><v>1048576</v></c></row>\
</sheetData></worksheet>",
        marker(token)
    );
    zip_package(
        &[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", root_rels),
            ("xl/workbook.xml", workbook),
            ("xl/_rels/workbook.xml.rels", workbook_rels),
            ("xl/worksheets/sheet1.xml", sheet),
        ],
        token,
    )
}

fn build_docx(token: &str) -> Result<Vec<u8>, S8Error> {
    let content_types = format!(
        "{XML_DECL}<Types xmlns=\"http://schemas.openxmlformats.org/package/2006/content-types\">\
<Default Extension=\"rels\" ContentType=\"application/vnd.openxmlformats-package.relationships+xml\"/>\
<Default Extension=\"xml\" ContentType=\"application/xml\"/>\
<Override PartName=\"/word/document.xml\" ContentType=\"application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml\"/>\
</Types>"
    );
    let root_rels = format!(
        "{XML_DECL}<Relationships xmlns=\"{RELS_NS}\">\
<Relationship Id=\"rId1\" Type=\"{OFFICE_DOC_REL}\" Target=\"word/document.xml\"/></Relationships>"
    );
    let document = format!(
        "{XML_DECL}<w:document xmlns:w=\"http://schemas.openxmlformats.org/wordprocessingml/2006/main\"><w:body>\
<w:p><w:r><w:t>{NOTICE}</w:t></w:r></w:p>\
<w:p><w:r><w:t>{}</w:t></w:r></w:p>\
</w:body></w:document>",
        marker(token)
    );
    zip_package(
        &[
            ("[Content_Types].xml", content_types),
            ("_rels/.rels", root_rels),
            ("word/document.xml", document),
        ],
        token,
    )
}

/// Escapes text for a PDF literal string.
fn pdf_literal(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        match ch {
            '(' | ')' | '\\' => {
                out.push('\\');
                out.push(ch);
            }
            c if c.is_ascii() && !c.is_ascii_control() => out.push(c),
            _ => out.push('?'),
        }
    }
    out
}

fn build_pdf(token: &str) -> Vec<u8> {
    let stream = format!(
        "BT /F1 10 Tf 40 760 Td ({}) Tj 0 -16 Td ({}) Tj ET",
        pdf_literal("Studio0808 Guard anti-ransomware decoy - do not modify."),
        pdf_literal(&marker(token))
    );
    let objects = [
        "<< /Type /Catalog /Pages 2 0 R >>".to_string(),
        "<< /Type /Pages /Kids [3 0 R] /Count 1 >>".to_string(),
        "<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents 4 0 R \
/Resources << /Font << /F1 5 0 R >> >> >>"
            .to_string(),
        format!(
            "<< /Length {} >>\nstream\n{stream}\nendstream",
            stream.len()
        ),
        "<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>".to_string(),
        format!(
            "<< /Title ({}) /Producer (Studio0808 Guard) >>",
            pdf_literal(NOTICE)
        ),
    ];

    let mut out: Vec<u8> = Vec::new();
    out.extend_from_slice(b"%PDF-1.4\n%\xE2\xE3\xCF\xD3\n");
    out.extend_from_slice(format!("% {}\n", marker(token)).as_bytes());
    let mut offsets = Vec::with_capacity(objects.len());
    for (i, body) in objects.iter().enumerate() {
        offsets.push(out.len());
        out.extend_from_slice(format!("{} 0 obj\n{body}\nendobj\n", i + 1).as_bytes());
    }
    let xref_at = out.len();
    out.extend_from_slice(format!("xref\n0 {}\n", objects.len() + 1).as_bytes());
    out.extend_from_slice(b"0000000000 65535 f \n");
    for off in offsets {
        out.extend_from_slice(format!("{off:010} 00000 n \n").as_bytes());
    }
    out.extend_from_slice(
        format!(
            "trailer\n<< /Size {} /Root 1 0 R /Info 6 0 R >>\nstartxref\n{xref_at}\n%%EOF\n",
            objects.len() + 1
        )
        .as_bytes(),
    );
    out
}

fn build_readme(token: &str) -> String {
    format!(
        "Studio0808 Guard - anti-ransomware decoy files\r\n\
==============================================\r\n\r\n\
The hidden files whose names start with \"!00_\" and contain \"s8canary\" in this folder are\r\n\
decoys (canary traps) placed by Studio0808 Guard. They contain no personal data.\r\n\r\n\
Ransomware usually encrypts files in alphabetical order, so it touches these decoys first.\r\n\
When a decoy is modified, renamed or deleted, Studio0808 Guard identifies the process that\r\n\
holds it and freezes (suspends) that process before it can encrypt your real documents.\r\n\
System and desktop processes (for example explorer.exe) are never frozen; you only get a warning.\r\n\r\n\
Please do not open, edit, rename or delete these files.\r\n\
To remove all decoys, turn off the Canary Shield in Studio0808 Guard; they are deleted automatically.\r\n\r\n\
Studio0808 Guard 防勒索誘餌檔說明：本資料夾中以「!00_」開頭且含「s8canary」的隱藏檔為誘餌，\r\n\
不含任何個人資料。誘餌被修改、改名或刪除時，系統會凍結可疑程序。關閉「勒索誘餌護盾」即自動清除。\r\n\r\n\
{}\r\n",
        marker(token)
    )
}

#[cfg(test)]
mod tests {
    use std::io::Read;

    use super::*;

    #[test]
    fn names_and_derivatives() {
        assert_eq!(CANARY_SPECS.len(), 4);
        for spec in CANARY_SPECS {
            assert!(spec.file_name.starts_with("!00_"));
            assert!(spec
                .file_name
                .to_ascii_lowercase()
                .contains(CANARY_NAME_MARKER));
            assert!(is_canary_file_name(spec.file_name));
            assert!(is_canary_file_name(&spec.file_name.to_ascii_uppercase()));
            assert!(!is_canary_derivative_name(spec.file_name));
            assert!(is_canary_derivative_name(&format!(
                "{}.locked",
                spec.file_name
            )));
        }
        assert!(!is_canary_file_name("budget.xlsx"));
        assert!(!is_canary_derivative_name("budget.xlsx.locked"));
    }

    #[test]
    fn tokens_are_random_256_bit_hex() {
        let a = generate_canary_token();
        let b = generate_canary_token();
        assert_eq!(a.len(), 64);
        assert!(a.chars().all(|c| c.is_ascii_hexdigit()));
        assert_ne!(a, b);
    }

    #[test]
    fn ooxml_decoys_are_valid_zip_packages_with_marker() {
        let token = generate_canary_token();
        for (kind, main_part) in [
            (CanaryKind::Xlsx, "xl/worksheets/sheet1.xml"),
            (CanaryKind::Docx, "word/document.xml"),
        ] {
            let bytes = build_canary_bytes(kind, &token).expect("build");
            assert!(bytes.starts_with(b"PK\x03\x04"));
            let mut archive = zip::ZipArchive::new(Cursor::new(bytes)).expect("valid zip");
            assert!(archive.by_name("[Content_Types].xml").is_ok());
            let mut body = String::new();
            archive
                .by_name(main_part)
                .expect("main part")
                .read_to_string(&mut body)
                .expect("read part");
            assert!(body.contains(&marker(&token)));
            assert!(body.contains("Studio0808 Guard"));
        }
    }

    fn find(hay: &[u8], needle: &[u8], from: usize) -> Option<usize> {
        hay.get(from..)?
            .windows(needle.len())
            .position(|w| w == needle)
            .map(|i| i + from)
    }

    #[test]
    fn pdf_decoy_has_consistent_xref_table() {
        let token = generate_canary_token();
        let pdf = build_canary_bytes(CanaryKind::Pdf, &token).expect("pdf");
        assert!(pdf.starts_with(b"%PDF-1.4"));
        assert!(pdf.ends_with(b"%%EOF\n"));
        assert!(find(&pdf, marker(&token).as_bytes(), 0).is_some());

        // Offsets are *byte* offsets (the header carries binary bytes), so
        // verify on the raw buffer: startxref -> "xref", and every in-use
        // entry -> its "N 0 obj" header.
        const STARTXREF: &[u8] = b"startxref\n";
        const XREF_HEAD: &[u8] = b"xref\n0 7\n0000000000 65535 f \n";
        let tail = find(&pdf, STARTXREF, 0).expect("startxref") + STARTXREF.len();
        let line_end = find(&pdf, b"\n", tail).expect("offset line");
        let xref_at: usize = std::str::from_utf8(&pdf[tail..line_end])
            .expect("ascii")
            .parse()
            .expect("numeric offset");
        assert!(pdf[xref_at..].starts_with(XREF_HEAD));
        let mut entry_at = xref_at + XREF_HEAD.len();
        for obj in 1..=6 {
            let entry = &pdf[entry_at..entry_at + 20];
            assert!(entry.ends_with(b" 00000 n \n"), "20-byte xref entry");
            let off: usize = std::str::from_utf8(&entry[..10])
                .expect("ascii")
                .parse()
                .expect("offset");
            let header = format!("{obj} 0 obj\n");
            assert!(pdf[off..].starts_with(header.as_bytes()));
            entry_at += 20;
        }
    }

    #[test]
    fn decoys_differ_per_deployment() {
        let a = build_canary_bytes(CanaryKind::Text, &generate_canary_token()).expect("a");
        let b = build_canary_bytes(CanaryKind::Text, &generate_canary_token()).expect("b");
        assert_ne!(a, b);
        assert!(String::from_utf8_lossy(&a).contains("Studio0808 Guard"));
    }

    #[test]
    fn manifest_round_trips() {
        let manifest = CanaryManifest {
            version: CANARY_MANIFEST_VERSION,
            deployed_at: Utc::now(),
            files: vec![CanaryManifestEntry {
                path: PathBuf::from("C:/Users/x/Documents/!00_Tax_Return_Scan_s8canary.pdf"),
                sha256: "ab".repeat(32),
            }],
        };
        let json = serde_json::to_string(&manifest).expect("serialize");
        let back: CanaryManifest = serde_json::from_str(&json).expect("deserialize");
        assert_eq!(back, manifest);
    }
}
