// SPDX-License-Identifier: MPL-2.0

//! Security integration tests for `s8guard_core::unpacker` (anti-zip-bomb & anti-Zip-Slip).

use std::io::{Cursor, Write};

use s8guard_core::{
    inspect_zip_bytes, is_zip_magic, validate_entry_name, ArchiveLimits, ArchiveTraversalAction,
};
use s8guard_types::S8Error;
use zip::write::SimpleFileOptions;
use zip::{CompressionMethod, ZipWriter};

fn build_zip_in_memory(entries: &[(&str, &[u8], CompressionMethod)]) -> Vec<u8> {
    let mut cursor = Cursor::new(Vec::new());
    {
        let mut writer = ZipWriter::new(&mut cursor);
        for &(name, data, method) in entries {
            let options = SimpleFileOptions::default().compression_method(method);
            writer.start_file(name, options).expect("start zip entry");
            writer.write_all(data).expect("write zip entry bytes");
        }
        writer.finish().expect("finish zip archive");
    }
    cursor.into_inner()
}

#[test]
fn zip_magic_detection_ignores_spoofed_extension() {
    let zip_bytes =
        build_zip_in_memory(&[("hello.txt", b"hello world", CompressionMethod::Stored)]);
    assert!(is_zip_magic(&zip_bytes));
    assert!(!is_zip_magic(b"not a zip file"));
    assert!(!is_zip_magic(b"PK\x03"));
}

#[test]
fn nested_two_layer_zip_extracts_purely_in_memory_with_breadcrumb() {
    let inner_zip = build_zip_in_memory(&[(
        "payload.txt",
        b"synthetic-inner-payload",
        CompressionMethod::Deflated,
    )]);
    let outer_zip = build_zip_in_memory(&[("inner.zip", &inner_zip, CompressionMethod::Deflated)]);

    let mut seen: Vec<(String, u8, Vec<u8>)> = Vec::new();
    let summary = inspect_zip_bytes(
        &outer_zip,
        "spoofed_image.jpg",
        &ArchiveLimits::default(),
        |entry| {
            seen.push((
                entry.display_path.to_string(),
                entry.depth,
                entry.bytes.to_vec(),
            ));
            Ok(ArchiveTraversalAction::Continue)
        },
    )
    .expect("inspect 2-layer nested zip");

    assert_eq!(summary.max_depth_reached, 2);
    assert_eq!(summary.entries_inspected, 2);
    assert!(!summary.stopped_early);
    assert_eq!(seen[0].0, "spoofed_image.jpg -> inner.zip");
    assert_eq!(seen[0].1, 1);
    assert_eq!(seen[1].0, "spoofed_image.jpg -> inner.zip -> payload.txt");
    assert_eq!(seen[1].1, 2);
    assert_eq!(seen[1].2, b"synthetic-inner-payload");
}

#[test]
fn anti_zip_bomb_blocks_20mb_zero_payload_with_high_expansion_ratio() {
    // Acceptance Criterion #2: dynamically compress 20 MiB of zero bytes in RAM
    // (~20 KiB compressed -> ~1000:1 ratio) and confirm streaming Read::take + ratio guard
    // aborts promptly around 10 MiB without allocating the full 20 MiB.
    let twenty_mb_zeros = vec![0u8; 20 * 1024 * 1024];
    let bomb_zip = build_zip_in_memory(&[(
        "zeros_20mb.bin",
        &twenty_mb_zeros,
        CompressionMethod::Deflated,
    )]);
    drop(twenty_mb_zeros);

    assert!(
        bomb_zip.len() < 64 * 1024,
        "20 MiB zero buffer should deflate under 64 KiB, got {} bytes",
        bomb_zip.len()
    );

    let mut callback_invoked = false;
    let err = inspect_zip_bytes(&bomb_zip, "bomb.zip", &ArchiveLimits::default(), |_entry| {
        callback_invoked = true;
        Ok(ArchiveTraversalAction::Continue)
    })
    .expect_err("20 MiB all-zero zip bomb must be blocked");

    assert!(
        !callback_invoked,
        "bomb entry must be aborted mid-stream before delivering payload to callback"
    );
    assert!(
        matches!(err, S8Error::ArchiveBombDetected { ref reason } if reason.contains("expansion ratio")),
        "expected ArchiveBombDetected with expansion ratio reason, got: {err:?}"
    );
}

#[test]
fn anti_zip_bomb_enforces_hard_byte_cap_via_read_take() {
    let payload = vec![0xA5u8; 2 * 1024 * 1024];
    let archive = build_zip_in_memory(&[("big.bin", &payload, CompressionMethod::Deflated)]);

    let strict_limits = ArchiveLimits {
        max_total_extract_bytes: 512 * 1024,
        max_single_entry_bytes: 512 * 1024,
        ..ArchiveLimits::default()
    };

    let err = inspect_zip_bytes(&archive, "capped.zip", &strict_limits, |_entry| {
        Ok(ArchiveTraversalAction::Continue)
    })
    .expect_err("entry exceeding hard Read::take cap must be rejected");

    assert!(
        matches!(err, S8Error::ArchiveBombDetected { .. }),
        "unexpected error: {err:?}"
    );
}

#[test]
fn anti_zip_bomb_blocks_excessive_nesting_depth() {
    // Wrap 6 layers deep while max_depth = 5.
    let mut current = b"deep-leaf".to_vec();
    for layer in (1..=6).rev() {
        let name = if layer == 6 {
            "leaf.txt".to_string()
        } else {
            format!("layer_{layer}.zip")
        };
        current = build_zip_in_memory(&[(&name, &current, CompressionMethod::Stored)]);
    }

    let limits = ArchiveLimits {
        max_depth: 5,
        ..ArchiveLimits::default()
    };

    let err = inspect_zip_bytes(&current, "nested6.zip", &limits, |_entry| {
        Ok(ArchiveTraversalAction::Continue)
    })
    .expect_err("6-layer nested zip must exceed max_depth = 5");

    assert!(
        matches!(err, S8Error::ArchiveBombDetected { ref reason } if reason.contains("depth")),
        "expected depth limit error, got: {err:?}"
    );
}

#[test]
fn anti_zip_slip_rejects_traversal_and_absolute_paths() {
    let malicious_names = [
        "../../Windows/System32/evil.dll",
        "safe/../../../etc/passwd",
        "/etc/shadow",
        "\\Windows\\win.ini",
        "C:\\Windows\\System32\\cmd.exe",
        "foo\0bar.txt",
    ];

    for bad_name in malicious_names {
        let err =
            validate_entry_name(bad_name, "evil.zip").expect_err("Zip Slip path must be rejected");
        assert!(matches!(err, S8Error::ArchiveBombDetected { .. }));
    }

    // End-to-end inside a real ZIP container:
    let zip_slip_archive = build_zip_in_memory(&[(
        "../../System32/hijack.dll",
        b"synthetic-bytes",
        CompressionMethod::Stored,
    )]);
    let err = inspect_zip_bytes(
        &zip_slip_archive,
        "slip.zip",
        &ArchiveLimits::default(),
        |_entry| Ok(ArchiveTraversalAction::Continue),
    )
    .expect_err("Zip Slip archive must be rejected");
    assert!(matches!(err, S8Error::ArchiveBombDetected { .. }));
}

#[test]
fn legitimate_ooxml_docx_structure_passes_cleanly() {
    let content_types = br#"<?xml version="1.0" encoding="UTF-8"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">
  <Default Extension="xml" ContentType="application/xml"/>
</Types>"#;
    // Repetitive but realistically sized (~1 MiB) XML body typical of Office documents.
    let mut doc_xml = String::from(r#"<?xml version="1.0" encoding="UTF-8"?><w:document><w:body>"#);
    for idx in 0..8_000 {
        doc_xml.push_str(&format!(
            "<w:p><w:r><w:t>Studio0808 quarterly report paragraph #{idx}.</w:t></w:r></w:p>"
        ));
    }
    doc_xml.push_str("</w:body></w:document>");

    let docx_bytes = build_zip_in_memory(&[
        (
            "[Content_Types].xml",
            content_types,
            CompressionMethod::Deflated,
        ),
        (
            "word/document.xml",
            doc_xml.as_bytes(),
            CompressionMethod::Deflated,
        ),
    ]);

    let summary = inspect_zip_bytes(
        &docx_bytes,
        "report.docx",
        &ArchiveLimits::default(),
        |_entry| Ok(ArchiveTraversalAction::Continue),
    )
    .expect("legitimate OOXML docx must unpack cleanly");

    assert!(summary.is_ooxml);
    assert_eq!(summary.entries_inspected, 2);
}
