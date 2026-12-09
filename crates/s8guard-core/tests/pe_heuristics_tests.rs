// SPDX-License-Identifier: MPL-2.0

//! Tests for `s8guard_core::pe_heuristics` including synthetic minimal PE64
//! builders, entropy, RWX detection, API combo scoring, signature weighting,
//! sensitivity thresholds, and malformed/truncated PE fuzz boundary cases.

use s8guard_core::{
    analyze_pe_bytes, classify_score, is_pe_magic, shannon_entropy, HeuristicClassification,
    HeuristicSensitivity, HIGH_ENTROPY_THRESHOLD, IMAGE_SCN_CNT_CODE, IMAGE_SCN_MEM_EXECUTE,
    IMAGE_SCN_MEM_WRITE,
};
use s8guard_pal::SignatureTrust;
use s8guard_types::{DetectionSource, S8Error, ScanVerdict, ThreatSeverity};

const IMAGE_SCN_MEM_READ: u32 = 0x4000_0000;
const IMAGE_SCN_CNT_INITIALIZED_DATA: u32 = 0x0000_0040;

struct SyntheticSection<'a> {
    name: [u8; 8],
    characteristics: u32,
    data: &'a [u8],
    /// Optional override for `SizeOfRawData` (used to craft out-of-bounds malformed PEs).
    declared_raw_size_override: Option<u32>,
    /// Optional override for `PointerToRawData` (used to craft wraparound/OOB headers).
    declared_raw_ptr_override: Option<u32>,
}

/// Deterministic high-entropy PRNG byte generator (pure math, zero shellcode).
fn high_entropy_bytes(len: usize, seed: u64) -> Vec<u8> {
    let mut state = seed;
    let mut out = Vec::with_capacity(len);
    for _ in 0..len {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^= z >> 31;
        out.push((z & 0xff) as u8);
    }
    out
}

fn align_up(value: usize, align: usize) -> usize {
    value.div_ceil(align) * align
}

fn pad_name(name: &str) -> [u8; 8] {
    let mut out = [0u8; 8];
    let bytes = name.as_bytes();
    let len = bytes.len().min(8);
    out[..len].copy_from_slice(&bytes[..len]);
    out
}

/// Builds a valid, harmless synthetic PE32+ (x86_64) image in memory with optional
/// custom sections and a valid Import Directory Table (`.idata`) that `goblin`
/// parses cleanly.
fn build_minimal_pe64(
    extra_sections: &[SyntheticSection<'_>],
    imports: &[(&str, &[&str])],
) -> Vec<u8> {
    const FILE_ALIGNMENT: usize = 0x200;
    const SECTION_ALIGNMENT: usize = 0x1000;
    const DOS_PE_OFFSET: usize = 0x80;
    const OPT_HEADER_SIZE: usize = 0xF0; // Standard PE32+ optional header with 16 data dirs.

    let has_imports = !imports.is_empty();
    let total_sections = extra_sections.len() + usize::from(has_imports);

    // Header size rounded up to FILE_ALIGNMENT.
    let raw_headers_end = DOS_PE_OFFSET + 4 + 20 + OPT_HEADER_SIZE + total_sections * 40;
    let size_of_headers = align_up(raw_headers_end, FILE_ALIGNMENT);

    // Layout RVA and raw file offsets for each section.
    let mut next_rva = SECTION_ALIGNMENT;
    let mut next_raw = size_of_headers;

    struct LaidOutSection {
        name: [u8; 8],
        virtual_size: u32,
        virtual_address: u32,
        size_of_raw_data: u32,
        pointer_to_raw_data: u32,
        characteristics: u32,
        file_bytes: Vec<u8>,
    }

    let mut laid_out: Vec<LaidOutSection> = Vec::with_capacity(total_sections);

    for sec in extra_sections {
        let aligned_raw = if sec.data.is_empty() {
            0
        } else {
            align_up(sec.data.len(), FILE_ALIGNMENT)
        };
        let mut padded = sec.data.to_vec();
        padded.resize(aligned_raw, 0);

        let vsize = sec.data.len().max(1) as u32;
        let ptr_raw = sec.declared_raw_ptr_override.unwrap_or(next_raw as u32);
        let size_raw = sec.declared_raw_size_override.unwrap_or(aligned_raw as u32);

        laid_out.push(LaidOutSection {
            name: sec.name,
            virtual_size: vsize,
            virtual_address: next_rva as u32,
            size_of_raw_data: size_raw,
            pointer_to_raw_data: ptr_raw,
            characteristics: sec.characteristics,
            file_bytes: padded,
        });

        next_rva += align_up(vsize as usize, SECTION_ALIGNMENT);
        next_raw += aligned_raw;
    }

    // Build `.idata` Import Directory section if imports were requested.
    let mut import_dir_rva: u32 = 0;
    let mut import_dir_size: u32 = 0;

    if has_imports {
        let idata_rva = next_rva as u32;
        let idata_bytes = build_idata_section(idata_rva, imports);
        import_dir_rva = idata_rva;
        import_dir_size = ((imports.len() + 1) * 20) as u32;

        let aligned_raw = align_up(idata_bytes.len(), FILE_ALIGNMENT);
        let mut padded = idata_bytes.clone();
        padded.resize(aligned_raw, 0);

        laid_out.push(LaidOutSection {
            name: pad_name(".idata"),
            virtual_size: idata_bytes.len() as u32,
            virtual_address: idata_rva,
            size_of_raw_data: aligned_raw as u32,
            pointer_to_raw_data: next_raw as u32,
            characteristics: IMAGE_SCN_CNT_INITIALIZED_DATA | IMAGE_SCN_MEM_READ,
            file_bytes: padded,
        });

        next_rva += align_up(idata_bytes.len(), SECTION_ALIGNMENT);
        next_raw += aligned_raw;
    }

    let size_of_image = next_rva as u32;
    let mut buf = vec![0u8; next_raw];

    // 1. DOS Header ("MZ" + e_lfanew at 0x3C).
    buf[0] = b'M';
    buf[1] = b'Z';
    buf[0x3C..0x40].copy_from_slice(&(DOS_PE_OFFSET as u32).to_le_bytes());

    // 2. PE Signature ("PE\0\0").
    buf[DOS_PE_OFFSET..DOS_PE_OFFSET + 4].copy_from_slice(b"PE\0\0");

    // 3. COFF File Header (20 bytes).
    let coff = DOS_PE_OFFSET + 4;
    buf[coff..coff + 2].copy_from_slice(&0x8664u16.to_le_bytes()); // AMD64
    buf[coff + 2..coff + 4].copy_from_slice(&(laid_out.len() as u16).to_le_bytes());
    buf[coff + 16..coff + 18].copy_from_slice(&(OPT_HEADER_SIZE as u16).to_le_bytes());
    buf[coff + 18..coff + 20].copy_from_slice(&0x0022u16.to_le_bytes()); // EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE

    // 4. Optional Header PE32+ (0xF0 bytes).
    let opt = coff + 20;
    buf[opt..opt + 2].copy_from_slice(&0x020Bu16.to_le_bytes()); // PE32+ magic
    buf[opt + 16..opt + 20].copy_from_slice(&(SECTION_ALIGNMENT as u32).to_le_bytes()); // AddressOfEntryPoint
    buf[opt + 24..opt + 32].copy_from_slice(&0x0000_0001_4000_0000u64.to_le_bytes()); // ImageBase
    buf[opt + 32..opt + 36].copy_from_slice(&(SECTION_ALIGNMENT as u32).to_le_bytes());
    buf[opt + 36..opt + 40].copy_from_slice(&(FILE_ALIGNMENT as u32).to_le_bytes());
    buf[opt + 48..opt + 50].copy_from_slice(&6u16.to_le_bytes()); // MajorSubsystemVersion
    buf[opt + 56..opt + 60].copy_from_slice(&size_of_image.to_le_bytes());
    buf[opt + 60..opt + 64].copy_from_slice(&(size_of_headers as u32).to_le_bytes());
    buf[opt + 68..opt + 70].copy_from_slice(&3u16.to_le_bytes()); // IMAGE_SUBSYSTEM_WINDOWS_CUI
    buf[opt + 108..opt + 112].copy_from_slice(&16u32.to_le_bytes()); // NumberOfRvaAndSizes

    // DataDirectory[1] = Import Table (starts at opt + 112 + 8 = opt + 120).
    if has_imports {
        buf[opt + 120..opt + 124].copy_from_slice(&import_dir_rva.to_le_bytes());
        buf[opt + 124..opt + 128].copy_from_slice(&import_dir_size.to_le_bytes());
    }

    // 5. Section Headers (40 bytes each) and Raw Section Data.
    let mut sec_hdr = opt + OPT_HEADER_SIZE;
    let mut write_cursor = size_of_headers;
    for sec in &laid_out {
        buf[sec_hdr..sec_hdr + 8].copy_from_slice(&sec.name);
        buf[sec_hdr + 8..sec_hdr + 12].copy_from_slice(&sec.virtual_size.to_le_bytes());
        buf[sec_hdr + 12..sec_hdr + 16].copy_from_slice(&sec.virtual_address.to_le_bytes());
        buf[sec_hdr + 16..sec_hdr + 20].copy_from_slice(&sec.size_of_raw_data.to_le_bytes());
        buf[sec_hdr + 20..sec_hdr + 24].copy_from_slice(&sec.pointer_to_raw_data.to_le_bytes());
        buf[sec_hdr + 36..sec_hdr + 40].copy_from_slice(&sec.characteristics.to_le_bytes());
        sec_hdr += 40;

        if !sec.file_bytes.is_empty() {
            let end = write_cursor + sec.file_bytes.len();
            buf[write_cursor..end].copy_from_slice(&sec.file_bytes);
            write_cursor = end;
        }
    }

    buf
}

/// Builds a well-formed PE32+ Import Directory Table section starting at `base_rva`.
fn build_idata_section(base_rva: u32, imports: &[(&str, &[&str])]) -> Vec<u8> {
    // Layout inside `.idata`:
    // [Import Descriptors: (N + 1) * 20 bytes]
    // [ILT arrays: each DLL has (funcs.len() + 1) * 8 bytes]
    // [IAT arrays: mirrored]
    // [DLL Name strings (NUL-terminated)]
    // [Hint/Name entries: 2-byte hint + ASCII name + NUL + optional align byte]
    let desc_table_len = (imports.len() + 1) * 20;
    let mut buf = vec![0u8; desc_table_len];

    let mut ilt_offsets = Vec::with_capacity(imports.len());
    let mut iat_offsets = Vec::with_capacity(imports.len());

    // Reserve space for ILT + IAT arrays.
    for &(_dll, funcs) in imports {
        let ilt_off = buf.len();
        buf.resize(ilt_off + (funcs.len() + 1) * 8, 0);
        let iat_off = buf.len();
        buf.resize(iat_off + (funcs.len() + 1) * 8, 0);
        ilt_offsets.push(ilt_off);
        iat_offsets.push(iat_off);
    }

    // Write DLL names, Hint/Name entries, thunks, and descriptors.
    for (idx, &(dll, funcs)) in imports.iter().enumerate() {
        let dll_name_off = buf.len();
        buf.extend_from_slice(dll.as_bytes());
        buf.push(0);

        let ilt_off = ilt_offsets[idx];
        let iat_off = iat_offsets[idx];

        for (f_idx, &func_name) in funcs.iter().enumerate() {
            if !buf.len().is_multiple_of(2) {
                buf.push(0);
            }
            let hint_name_rva = u64::from(base_rva + buf.len() as u32);
            buf.extend_from_slice(&0u16.to_le_bytes()); // Hint = 0
            buf.extend_from_slice(func_name.as_bytes());
            buf.push(0);

            let ilt_entry = ilt_off + f_idx * 8;
            let iat_entry = iat_off + f_idx * 8;
            buf[ilt_entry..ilt_entry + 8].copy_from_slice(&hint_name_rva.to_le_bytes());
            buf[iat_entry..iat_entry + 8].copy_from_slice(&hint_name_rva.to_le_bytes());
        }

        // Fill 20-byte IMAGE_IMPORT_DESCRIPTOR.
        let desc_off = idx * 20;
        let orig_first_thunk = base_rva + ilt_off as u32;
        let name_rva = base_rva + dll_name_off as u32;
        let first_thunk = base_rva + iat_off as u32;

        buf[desc_off..desc_off + 4].copy_from_slice(&orig_first_thunk.to_le_bytes());
        buf[desc_off + 12..desc_off + 16].copy_from_slice(&name_rva.to_le_bytes());
        buf[desc_off + 16..desc_off + 20].copy_from_slice(&first_thunk.to_le_bytes());
    }

    buf
}

#[test]
fn non_pe_inputs_are_skipped_immediately() {
    assert!(!is_pe_magic(b""));
    assert!(!is_pe_magic(b"M"));
    assert!(!is_pe_magic(b"\x7fELF\x02\x01\x01"));
    assert!(!is_pe_magic(b"%PDF-1.7\nhello"));

    assert!(analyze_pe_bytes(b"", &SignatureTrust::Unsigned).is_none());
    assert!(analyze_pe_bytes(b"hello world", &SignatureTrust::Unsigned).is_none());
    assert!(analyze_pe_bytes(b"\x7fELF", &SignatureTrust::Unsigned).is_none());
}

#[test]
fn shannon_entropy_edge_cases_and_bounds() {
    assert_eq!(shannon_entropy(b""), 0.0);
    assert_eq!(shannon_entropy(&vec![0x41u8; 4096]), 0.0);

    let alternating: Vec<u8> = (0..4096).map(|i| (i & 1) as u8).collect();
    assert!((shannon_entropy(&alternating) - 1.0).abs() < 1e-6);

    let uniform: Vec<u8> = (0..4096).map(|i| (i & 0xff) as u8).collect();
    assert!((shannon_entropy(&uniform) - 8.0).abs() < 1e-6);

    let prng = high_entropy_bytes(4096, 0x1234_5678_9abc_def0);
    assert!(shannon_entropy(&prng) > HIGH_ENTROPY_THRESHOLD);
}

#[test]
fn clean_unsigned_pe_with_benign_or_single_api_scores_zero() {
    let low_entropy_text = vec![0x90u8; 1024]; // Benign low-entropy padding bytes.
    let pe = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &low_entropy_text,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[(
            "KERNEL32.dll",
            &["ExitProcess", "GetStdHandle", "VirtualAllocEx"],
        )],
    );

    let report = analyze_pe_bytes(&pe, &SignatureTrust::Unsigned).expect("valid PE report");
    assert!(!report.malformed_pe);
    assert_eq!(report.score, 0, "unexpected reasons: {:?}", report.reasons);
    assert!(report.reasons.is_empty());

    for sensitivity in 1..=3 {
        assert_eq!(
            report.to_verdict(sensitivity).expect("verdict"),
            ScanVerdict::Clean
        );
    }
}

#[test]
fn rwx_high_entropy_and_invalid_signature_triggers_high_score_alert() {
    let packed_payload = high_entropy_bytes(4096, 0xdead_beef_cafe_babe);
    let pe = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_WRITE
                | IMAGE_SCN_MEM_READ,
            data: &packed_payload,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[],
    );

    // Regression (v1.11.1): Unsigned legacy packed + RWX DLL (e.g. AdobeLM.dll.bak / UPX tool)
    // without malicious API combos or tampered signature must stay Clean under default Balanced mode.
    let legacy_packed_report = analyze_pe_bytes(&pe, &SignatureTrust::Unsigned).expect("legacy");
    assert_eq!(legacy_packed_report.score, 45);
    assert_eq!(
        legacy_packed_report.to_verdict(2).expect("balanced"),
        ScanVerdict::Clean
    );

    let trust = SignatureTrust::InvalidOrRevoked {
        reason: "embedded authenticode digest mismatch".to_string(),
    };
    let report = analyze_pe_bytes(&pe, &trust).expect("analyze synthetic PE");

    assert!(!report.malformed_pe);
    assert!(report.max_section_entropy > HIGH_ENTROPY_THRESHOLD);
    assert_eq!(report.score, 100);
    assert!(
        report
            .reasons
            .iter()
            .any(|r| r.contains("High-entropy executable section")),
        "missing high-entropy reason: {:?}",
        report.reasons
    );
    assert!(
        report.reasons.iter().any(|r| r.contains("RWX")),
        "missing RWX reason: {:?}",
        report.reasons
    );
    assert!(
        report
            .reasons
            .iter()
            .any(|r| r.contains("Invalid, tampered, or revoked digital signature")),
        "missing invalid signature reason: {:?}",
        report.reasons
    );

    // Must classify as Malicious (Critical) across all sensitivity levels 1..=3.
    for sensitivity in 1..=3 {
        let verdict = report.to_verdict(sensitivity).expect("verdict");
        assert!(
            matches!(
                verdict,
                ScanVerdict::Malicious {
                    severity: ThreatSeverity::Critical,
                    source: DetectionSource::Heuristic { score: 100, .. },
                    ..
                }
            ),
            "expected Malicious Critical at sensitivity {sensitivity}, got {verdict:?}"
        );
    }
}

#[test]
fn trusted_third_party_signer_discounts_packed_commercial_binary() {
    let packed_payload = high_entropy_bytes(4096, 0x1111_2222_3333_4444);
    let pe = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".vmp0"),
            characteristics: IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_WRITE
                | IMAGE_SCN_MEM_READ,
            data: &packed_payload,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[],
    );

    let third_party = SignatureTrust::TrustedThirdParty {
        subject: "Legit Commercial AntiCheat Inc.".to_string(),
    };
    let report = analyze_pe_bytes(&pe, &third_party).expect("analyze signed third-party PE");
    assert_eq!(report.score, 0);
    for sensitivity in 1..=3 {
        assert_eq!(
            report.to_verdict(sensitivity).expect("verdict"),
            ScanVerdict::Clean
        );
    }

    // Trusted OS vendor must short-circuit to WhitelistedTrustedSigner.
    let os_vendor = SignatureTrust::TrustedOsVendor {
        subject: "Microsoft Windows".to_string(),
    };
    let os_report = analyze_pe_bytes(&pe, &os_vendor).expect("analyze OS vendor PE");
    assert_eq!(os_report.score, 0);
    assert_eq!(
        os_report.to_verdict(2).expect("os verdict"),
        ScanVerdict::WhitelistedTrustedSigner {
            signer: "Microsoft Windows".to_string()
        }
    );
}

#[test]
fn suspicious_api_combinations_score_accurately_without_single_api_false_positives() {
    let benign_code = vec![0x90u8; 512];

    // 1. Remote process injection combination (VirtualAllocEx + WriteProcessMemory + CreateRemoteThread).
    let pe_inject = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[(
            "KERNEL32.dll",
            &["VirtualAllocEx", "WriteProcessMemory", "CreateRemoteThread"],
        )],
    );
    let inject_report = analyze_pe_bytes(&pe_inject, &SignatureTrust::Unsigned).expect("inject");
    assert_eq!(inject_report.score, 40);
    assert!(inject_report
        .reasons
        .iter()
        .any(|r| r.contains("process injection")));

    // 1b. Variant using NtQueueApcThread.
    let pe_apc = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[
            ("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory"]),
            ("ntdll.dll", &["NtQueueApcThread"]),
        ],
    );
    let apc_report = analyze_pe_bytes(&pe_apc, &SignatureTrust::Unsigned).expect("apc");
    assert_eq!(apc_report.score, 40);

    // 1c. Partial pair (missing execution primitive) must score 0.
    let pe_partial = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[("KERNEL32.dll", &["VirtualAllocEx", "WriteProcessMemory"])],
    );
    let partial_report = analyze_pe_bytes(&pe_partial, &SignatureTrust::Unsigned).expect("partial");
    assert_eq!(partial_report.score, 0);

    // 2. Keylogger combo (SetWindowsHookExW + GetAsyncKeyState) vs single API.
    let pe_keylog = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[("USER32.dll", &["SetWindowsHookExW", "GetAsyncKeyState"])],
    );
    let keylog_report = analyze_pe_bytes(&pe_keylog, &SignatureTrust::Unsigned).expect("keylog");
    assert_eq!(keylog_report.score, 35);
    assert!(keylog_report
        .reasons
        .iter()
        .any(|r| r.contains("keylogging")));

    let pe_hook_only = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[("USER32.dll", &["SetWindowsHookExW"])],
    );
    assert_eq!(
        analyze_pe_bytes(&pe_hook_only, &SignatureTrust::Unsigned)
            .expect("hook only")
            .score,
        0
    );

    // 3. Credential theft (CryptUnprotectData + unsigned high-entropy) vs clean low-entropy DPAPI app.
    let pe_dpapi_clean = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &benign_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[("CRYPT32.dll", &["CryptUnprotectData"])],
    );
    assert_eq!(
        analyze_pe_bytes(&pe_dpapi_clean, &SignatureTrust::Unsigned)
            .expect("clean dpapi")
            .score,
        0
    );

    let packed_code = high_entropy_bytes(4096, 0xaaaa_bbbb_cccc_dddd);
    let pe_cred_stealer = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".upx0"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &packed_code,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[("CRYPT32.dll", &["CryptUnprotectData"])],
    );
    let cred_report =
        analyze_pe_bytes(&pe_cred_stealer, &SignatureTrust::Unsigned).expect("cred stealer");
    // High-entropy (+30) + packer section name (+15) + credential theft combo (+30) = 75.
    assert_eq!(cred_report.score, 75);
    assert!(cred_report
        .reasons
        .iter()
        .any(|r| r.contains("Credential theft")));
    assert!(matches!(
        cred_report.to_verdict(2).expect("balanced verdict"),
        ScanVerdict::Malicious { .. }
    ));

    // 4. UTF-16LE "lsass.exe" reference + unsigned high-entropy section.
    let mut data_with_lsass = high_entropy_bytes(2048, 0x5555_6666_7777_8888);
    let utf16_lsass: Vec<u8> = "LSASS.EXE"
        .encode_utf16()
        .flat_map(u16::to_le_bytes)
        .collect();
    data_with_lsass.extend_from_slice(&utf16_lsass);

    let pe_lsass = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &data_with_lsass,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[],
    );
    let lsass_report = analyze_pe_bytes(&pe_lsass, &SignatureTrust::Unsigned).expect("lsass");
    // High-entropy (+30) + LSASS unsigned high-entropy (+30) = 60.
    assert_eq!(lsass_report.score, 60);
    assert!(lsass_report
        .reasons
        .iter()
        .any(|r| r.contains("LSASS access")));
}

#[test]
fn sensitivity_thresholds_match_fc03_specification() {
    // Level 1 (Conservative): >= 85 Malicious, 70..=84 Suspicious, < 70 Clean.
    assert_eq!(
        classify_score(69, HeuristicSensitivity::Conservative),
        HeuristicClassification::Clean
    );
    assert_eq!(
        classify_score(70, HeuristicSensitivity::Conservative),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(84, HeuristicSensitivity::Conservative),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(85, HeuristicSensitivity::Conservative),
        HeuristicClassification::Malicious
    );

    // Level 2 (Balanced): >= 75 Malicious, 55..=74 Suspicious, < 55 Clean.
    assert_eq!(
        classify_score(54, HeuristicSensitivity::Balanced),
        HeuristicClassification::Clean
    );
    assert_eq!(
        classify_score(55, HeuristicSensitivity::Balanced),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(74, HeuristicSensitivity::Balanced),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(75, HeuristicSensitivity::Balanced),
        HeuristicClassification::Malicious
    );

    // Level 3 (Aggressive): >= 60 Malicious, 45..=59 Suspicious, < 45 Clean.
    assert_eq!(
        classify_score(44, HeuristicSensitivity::Aggressive),
        HeuristicClassification::Clean
    );
    assert_eq!(
        classify_score(45, HeuristicSensitivity::Aggressive),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(59, HeuristicSensitivity::Aggressive),
        HeuristicClassification::Suspicious
    );
    assert_eq!(
        classify_score(60, HeuristicSensitivity::Aggressive),
        HeuristicClassification::Malicious
    );

    // Out-of-range sensitivity values are cleanly rejected.
    assert!(matches!(
        HeuristicSensitivity::try_from(0),
        Err(S8Error::InvalidConfig(_))
    ));
    assert!(matches!(
        HeuristicSensitivity::try_from(4),
        Err(S8Error::InvalidConfig(_))
    ));
}

#[test]
fn malformed_and_truncated_pe_boundary_cases_never_panic() {
    // Case 1: Bare 2-byte "MZ".
    let c1 = b"MZ".to_vec();

    // Case 2: Truncated garbage starting with "MZ".
    let c2 = vec![b'M', b'Z', 0x00, 0xFF, 0xFE, 0xFD, 0xFC, 0x01];

    // Case 3: DOS header with extreme e_lfanew = 0xFFFF_FFFF.
    let mut c3 = vec![0u8; 0x80];
    c3[0] = b'M';
    c3[1] = b'Z';
    c3[0x3C..0x40].copy_from_slice(&u32::MAX.to_le_bytes());

    // Case 4: Valid e_lfanew pointing to "PE\0\0" truncated mid-COFF header.
    let mut c4 = vec![0u8; 0x90];
    c4[0] = b'M';
    c4[1] = b'Z';
    c4[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    c4[0x80..0x84].copy_from_slice(b"PE\0\0");

    // Case 5: Valid PE signature claiming 65,535 sections in a tiny 512-byte buffer.
    let mut c5 = vec![0u8; 512];
    c5[0] = b'M';
    c5[1] = b'Z';
    c5[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());
    c5[0x80..0x84].copy_from_slice(b"PE\0\0");
    c5[0x84..0x86].copy_from_slice(&0x8664u16.to_le_bytes());
    c5[0x86..0x88].copy_from_slice(&u16::MAX.to_le_bytes());

    // Case 6: Crafted section claiming SizeOfRawData = 2 GiB on a 4 KiB file!
    let small_payload = vec![0x42u8; 512];
    let c6 = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".text"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &small_payload,
            declared_raw_size_override: Some(0x8000_0000), // 2 GiB!
            declared_raw_ptr_override: None,
        }],
        &[],
    );

    // Case 7: Crafted section causing pointer_to_raw_data + size_of_raw_data overflow/OOB.
    let c7 = build_minimal_pe64(
        &[SyntheticSection {
            name: pad_name(".boom"),
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &small_payload,
            declared_raw_size_override: Some(0x0000_1000),
            declared_raw_ptr_override: Some(0xFFFF_FF00),
        }],
        &[],
    );

    // Case 8: Non-UTF-8 raw bytes in section name.
    let c8 = build_minimal_pe64(
        &[SyntheticSection {
            name: [0xFF, 0xFE, 0x80, 0x81, 0xC0, 0x00, 0x00, 0x00],
            characteristics: IMAGE_SCN_CNT_CODE | IMAGE_SCN_MEM_EXECUTE | IMAGE_SCN_MEM_READ,
            data: &small_payload,
            declared_raw_size_override: None,
            declared_raw_ptr_override: None,
        }],
        &[],
    );

    let malformed_cases: &[(&str, Vec<u8>)] = &[
        ("bare_mz", c1),
        ("truncated_garbage", c2),
        ("extreme_e_lfanew", c3),
        ("truncated_coff", c4),
        ("65535_sections", c5),
        ("2gb_section_on_4kb_file", c6),
        ("overflowing_raw_ptr", c7),
    ];

    for (label, bytes) in malformed_cases {
        let report = analyze_pe_bytes(bytes, &SignatureTrust::Unsigned)
            .unwrap_or_else(|| panic!("case '{label}' starts with MZ and must yield a report"));
        assert!(
            report.malformed_pe,
            "case '{label}' should be flagged malformed_pe"
        );
        assert!(
            report.score > 0 && !report.reasons.is_empty(),
            "case '{label}' should record an anomaly score and reason"
        );

        // Combining malformed PE with InvalidOrRevoked signature escalates to Suspicious/Malicious.
        let tampered_report = analyze_pe_bytes(
            bytes,
            &SignatureTrust::InvalidOrRevoked {
                reason: "corrupted signature".to_string(),
            },
        )
        .expect("tampered malformed report");
        assert!(
            tampered_report.score >= 60,
            "case '{label}' + InvalidOrRevoked should score >= 60, got {}",
            tampered_report.score
        );
    }

    // Case 8 (non-UTF-8 section name) must parse cleanly without panicking.
    let non_utf8_report =
        analyze_pe_bytes(&c8, &SignatureTrust::Unsigned).expect("non-UTF-8 section name report");
    assert_eq!(non_utf8_report.sections.len(), 1);
    assert!(!non_utf8_report.sections[0].name.is_empty());
}

#[cfg(windows)]
#[test]
fn real_windows_system_binary_parses_cleanly_without_false_positive() {
    let notepad = std::path::Path::new(r"C:\Windows\System32\notepad.exe");
    if !notepad.exists() {
        return;
    }

    let bytes = std::fs::read(notepad).expect("read System32 notepad.exe");
    let unsigned_report =
        analyze_pe_bytes(&bytes, &SignatureTrust::Unsigned).expect("parse real notepad.exe");
    assert!(!unsigned_report.malformed_pe);
    assert!(!unsigned_report.sections.is_empty());
    assert!(
        !matches!(
            unsigned_report.to_verdict(2).expect("verdict"),
            ScanVerdict::Malicious { .. }
        ),
        "real notepad.exe must not false-positive as Malicious: score={}, reasons={:?}",
        unsigned_report.score,
        unsigned_report.reasons
    );

    let trusted_report = analyze_pe_bytes(
        &bytes,
        &SignatureTrust::TrustedOsVendor {
            subject: "Microsoft Windows".to_string(),
        },
    )
    .expect("parse trusted notepad.exe");
    assert_eq!(trusted_report.score, 0);
    assert_eq!(
        trusted_report.to_verdict(2).expect("trusted verdict"),
        ScanVerdict::WhitelistedTrustedSigner {
            signer: "Microsoft Windows".to_string()
        }
    );
}
