// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Cryptographically verified signature bundle updater, anti-rollback verifier,
//! and Ed25519 bundle signing/packing engine for Studio0808 Guard (`FC-06`).
//!
//! Security guarantees:
//! - `#![forbid(unsafe_code)]` enforced at crate root (Red Line 1).
//! - Strict Ed25519 verification via [`ed25519_dalek::VerifyingKey::verify_strict`]
//!   to prevent signature malleability and small-subgroup attacks (Red Line 4).
//! - Monotonic version anti-rollback enforcement (`S8Error::RollbackDetected`).
//! - Hard `offline_mode` short-circuit (`S8Error::OfflineModeBlocked`) with full
//!   support for air-gapped local directory bundle imports.
//! - Anti-decompression-bomb Zstd+Tar extraction with streaming output and expansion
//!   ratio caps plus Tar-Slip path validation (Red Line 3).
//! - Zero-downtime atomic hot-reload via [`s8guard_core::ScanEngine::update_signatures`].

pub mod bundle;
pub mod crypto;
mod fs_safety;
pub mod manifest;
pub mod updater;

pub use bundle::{
    extract_verified_bundle, pack_and_sign_bundle, BundleLimits, PackBundleRequest,
    PackedBundleOutput, UnpackedBundle, BUNDLE_HASHES_ENTRY, BUNDLE_KILLSWITCH_ENTRY,
    BUNDLE_RULES_ENTRY, DEFAULT_APP_DOWNLOAD_URL, DEFAULT_BUNDLE_URL_BASE,
    DEFAULT_MAX_BUNDLE_COMPRESSED_BYTES, DEFAULT_MAX_BUNDLE_DECOMPRESSED_BYTES,
    DEFAULT_MAX_BUNDLE_ENTRIES, DEFAULT_MAX_BUNDLE_EXPANSION_RATIO, DEFAULT_RATIO_CHECK_MIN_BYTES,
};
pub use crypto::{
    decode_signature_text, load_signing_key, load_verifying_key_file, official_verifying_key,
    parse_verifying_key_hex, sign_bytes_hex, verify_manifest_signature, verifying_key_to_hex,
    write_keypair_files, GeneratedKeypair, KeypairFiles, DEFAULT_KEYPAIR_STEM,
    MAX_KEY_OR_SIG_FILE_BYTES, OFFICIAL_VERIFYING_KEY_HEX,
};
pub use ed25519_dalek::{SigningKey, VerifyingKey};
pub use manifest::{
    check_app_version, check_current_app_version, AppVersionCheck, UpdateManifest,
    CURRENT_MANIFEST_FILENAME, MANIFEST_FILENAME, MANIFEST_SIG_FILENAME, MAX_MANIFEST_BYTES,
};
pub use updater::{
    LoadedSignatures, SignatureUpdater, UpdateOptions, UpdateResult, DEFAULT_CONNECT_TIMEOUT,
    DEFAULT_READ_TIMEOUT,
};
