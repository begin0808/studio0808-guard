// SPDX-License-Identifier: MPL-2.0

//! Ed25519 cryptographic root of trust, strict signature verification, and
//! offline key management for Studio0808 Guard (`s8guard-updater`).
//!
//! Security invariants:
//! - Always uses [`ed25519_dalek::VerifyingKey::verify_strict`] to defeat
//!   Ed25519 signature malleability and small-subgroup attacks.
//! - Private signing keys are NEVER embedded in source code. The built-in
//!   [`OFFICIAL_VERIFYING_KEY_HEX`] is a verifiable nothing-up-my-sleeve
//!   placeholder curve point with no known private key until replaced by the
//!   Studio0808 offline release signing public key.
//! - Secret key material loaded or generated in memory is wrapped in
//!   [`zeroize::Zeroizing`] and redacted in `Debug` output.

use std::fmt;
use std::path::{Path, PathBuf};

use ed25519_dalek::{Signature, Signer, SigningKey, VerifyingKey};
use rand_core::OsRng;
use s8guard_core::encode_hex;
use s8guard_types::S8Error;
use zeroize::Zeroizing;

use crate::fs_safety::{
    ensure_safe_dir, read_file_bounded_safe, write_atomic_safe, write_new_secret_file,
};

/// Maximum accepted size of a signature or key file on disk (4 KiB).
pub const MAX_KEY_OR_SIG_FILE_BYTES: u64 = 4 * 1024;

/// Default filename stem produced by [`write_keypair_files`].
pub const DEFAULT_KEYPAIR_STEM: &str = "s8guard-signing";

/// Built-in Studio0808 Guard official Ed25519 verifying (public) key (64 hex chars / 32 bytes).
///
/// Corresponds to the offline Studio0808 Guard release signing key held outside the repository
/// (and stored in GitHub Actions secret `S8GUARD_SIGNING_KEY_HEX` for the automated signature
/// factory). Private signing keys are NEVER embedded in source code.
pub const OFFICIAL_VERIFYING_KEY_HEX: &str =
    "d187ec388a4343334b49b6ad74e29b44bee975373f70c38e208b02ca9c6ea030";

/// Returns the built-in Studio0808 Guard official Ed25519 [`VerifyingKey`].
pub fn official_verifying_key() -> Result<VerifyingKey, S8Error> {
    parse_verifying_key_hex(OFFICIAL_VERIFYING_KEY_HEX)
}

/// Newly generated Ed25519 keypair with zeroized secret seed material.
pub struct GeneratedKeypair {
    signing_key: SigningKey,
    verifying_key: VerifyingKey,
}

impl fmt::Debug for GeneratedKeypair {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("GeneratedKeypair")
            .field("signing_key", &"[REDACTED]")
            .field("verifying_key_hex", &self.verifying_key_hex())
            .finish()
    }
}

impl GeneratedKeypair {
    /// Generates a fresh Ed25519 keypair from the operating system CSPRNG (`OsRng`).
    #[must_use]
    pub fn generate() -> Self {
        use rand_core::RngCore;
        let mut seed = Zeroizing::new([0u8; 32]);
        OsRng.fill_bytes(&mut *seed);
        let signing_key = SigningKey::from_bytes(&seed);
        let verifying_key = signing_key.verifying_key();
        Self {
            signing_key,
            verifying_key,
        }
    }

    /// Returns a reference to the [`SigningKey`].
    #[must_use]
    pub fn signing_key(&self) -> &SigningKey {
        &self.signing_key
    }

    /// Returns the paired [`VerifyingKey`].
    #[must_use]
    pub fn verifying_key(&self) -> VerifyingKey {
        self.verifying_key
    }

    /// Encodes the 32-byte secret signing seed as 64 lowercase hex characters wrapped in
    /// [`Zeroizing`] so memory is scrubbed on drop.
    #[must_use]
    pub fn signing_key_hex(&self) -> Zeroizing<String> {
        let secret_bytes = Zeroizing::new(self.signing_key.to_bytes());
        Zeroizing::new(encode_hex(&secret_bytes))
    }

    /// Encodes the 32-byte public verifying key as 64 lowercase hex characters.
    #[must_use]
    pub fn verifying_key_hex(&self) -> String {
        encode_hex(&self.verifying_key.to_bytes())
    }
}

/// Paths created on disk by [`write_keypair_files`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KeypairFiles {
    /// Path to the secret signing key file (`<stem>.sec`). NEVER commit to Git!
    pub secret_key_path: PathBuf,
    /// Path to the public verifying key file (`<stem>.pub`).
    pub public_key_path: PathBuf,
    /// 64-character lowercase hex encoding of the public verifying key.
    pub public_key_hex: String,
}

/// Generates a new Ed25519 keypair and writes `<stem>.sec` (refusing overwrite) and
/// `<stem>.pub` into `out_dir`.
pub fn write_keypair_files(out_dir: &Path, stem: Option<&str>) -> Result<KeypairFiles, S8Error> {
    let safe_dir = ensure_safe_dir(out_dir)?;
    let stem = stem
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_KEYPAIR_STEM);

    validate_filename_stem(stem)?;

    let keypair = GeneratedKeypair::generate();
    let secret_key_path = safe_dir.join(format!("{stem}.sec"));
    let public_key_path = safe_dir.join(format!("{stem}.pub"));

    let mut secret_contents = Zeroizing::new(String::with_capacity(65));
    secret_contents.push_str(&keypair.signing_key_hex());
    secret_contents.push('\n');

    write_new_secret_file(&secret_key_path, secret_contents.as_bytes())?;

    let public_key_hex = keypair.verifying_key_hex();
    let public_contents = format!("{public_key_hex}\n");
    write_atomic_safe(&public_key_path, public_contents.as_bytes())?;

    Ok(KeypairFiles {
        secret_key_path,
        public_key_path,
        public_key_hex,
    })
}

/// Loads an Ed25519 [`SigningKey`] from a `.sec` hex file on disk (anti-reparse guarded).
pub fn load_signing_key(path: &Path) -> Result<SigningKey, S8Error> {
    let raw = Zeroizing::new(read_file_bounded_safe(path, MAX_KEY_OR_SIG_FILE_BYTES)?);
    let text = std::str::from_utf8(&raw)
        .map_err(|_| S8Error::SignatureInvalid {
            reason: "signing key file is not valid UTF-8".to_string(),
        })?
        .trim();
    let seed = Zeroizing::new(decode_hex_32(text, "signing key")?);
    Ok(SigningKey::from_bytes(&seed))
}

/// Loads an Ed25519 [`VerifyingKey`] from a `.pub` hex file on disk (anti-reparse guarded).
pub fn load_verifying_key_file(path: &Path) -> Result<VerifyingKey, S8Error> {
    let raw = read_file_bounded_safe(path, MAX_KEY_OR_SIG_FILE_BYTES)?;
    let text = std::str::from_utf8(&raw)
        .map_err(|_| S8Error::SignatureInvalid {
            reason: "public key file is not valid UTF-8".to_string(),
        })?
        .trim();
    parse_verifying_key_hex(text)
}

/// Parses a 64-character hexadecimal Ed25519 verifying key and rejects weak/small-order keys.
pub fn parse_verifying_key_hex(hex_str: &str) -> Result<VerifyingKey, S8Error> {
    let bytes = decode_hex_32(hex_str.trim(), "verifying key")?;
    let vk = VerifyingKey::from_bytes(&bytes).map_err(|err| S8Error::SignatureInvalid {
        reason: format!("invalid Ed25519 verifying key: {err}"),
    })?;
    if vk.is_weak() {
        return Err(S8Error::SignatureInvalid {
            reason: "weak / small-order Ed25519 verifying key rejected".to_string(),
        });
    }
    Ok(vk)
}

/// Formats an Ed25519 [`VerifyingKey`] as 64 lowercase hexadecimal characters.
#[must_use]
pub fn verifying_key_to_hex(key: &VerifyingKey) -> String {
    encode_hex(&key.to_bytes())
}

/// Signs arbitrary raw `message` bytes with `signing_key` and returns the 64-byte
/// Ed25519 signature encoded as 128 lowercase hexadecimal characters.
#[must_use]
pub fn sign_bytes_hex(signing_key: &SigningKey, message: &[u8]) -> String {
    let sig = signing_key.sign(message);
    encode_bytes_hex(&sig.to_bytes())
}

/// Strictly verifies an Ed25519 signature (`manifest.json.sig`) over raw `manifest_bytes`
/// using [`VerifyingKey::verify_strict`] (defeating signature malleability).
///
/// Accepts either 128-character hexadecimal encoding (primary) or standard Base64 encoding
/// of the 64-byte Ed25519 signature.
pub fn verify_manifest_signature(
    verifying_key: &VerifyingKey,
    manifest_bytes: &[u8],
    signature_text: &str,
) -> Result<(), S8Error> {
    if verifying_key.is_weak() {
        return Err(S8Error::SignatureInvalid {
            reason: "verifying key is weak / small-order".to_string(),
        });
    }

    let signature = decode_signature_text(signature_text)?;

    verifying_key
        .verify_strict(manifest_bytes, &signature)
        .map_err(|err| S8Error::SignatureInvalid {
            reason: format!("Ed25519 strict verification failed: {err}"),
        })
}

/// Decodes a 64-byte Ed25519 signature from either 128-char hex or standard Base64.
pub fn decode_signature_text(sig_text: &str) -> Result<Signature, S8Error> {
    let trimmed = sig_text.trim();
    if trimmed.is_empty() {
        return Err(S8Error::SignatureInvalid {
            reason: "signature file is empty".to_string(),
        });
    }

    let bytes: [u8; 64] = if trimmed.len() == 128 && trimmed.bytes().all(|b| b.is_ascii_hexdigit())
    {
        decode_hex_64(trimmed)?
    } else {
        decode_base64_64(trimmed)?
    };

    Ok(Signature::from_bytes(&bytes))
}

fn validate_filename_stem(stem: &str) -> Result<(), S8Error> {
    if stem.contains('/')
        || stem.contains('\\')
        || stem.contains("..")
        || stem.contains('\0')
        || stem.starts_with('.')
    {
        return Err(S8Error::InvalidConfig(format!(
            "unsafe key filename stem '{stem}'"
        )));
    }
    Ok(())
}

fn decode_hex_nibble(b: u8) -> Option<u8> {
    match b {
        b'0'..=b'9' => Some(b - b'0'),
        b'a'..=b'f' => Some(b - b'a' + 10),
        b'A'..=b'F' => Some(b - b'A' + 10),
        _ => None,
    }
}

fn decode_hex_32(input: &str, label: &str) -> Result<[u8; 32], S8Error> {
    let bytes = input.as_bytes();
    if bytes.len() != 64 {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "invalid {label} length: expected 64 hex chars, got {}",
                bytes.len()
            ),
        });
    }
    let mut out = [0u8; 32];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| S8Error::SignatureInvalid {
            reason: format!("invalid hex character in {label}"),
        })?;
        let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| S8Error::SignatureInvalid {
            reason: format!("invalid hex character in {label}"),
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn decode_hex_64(input: &str) -> Result<[u8; 64], S8Error> {
    let bytes = input.as_bytes();
    if bytes.len() != 128 {
        return Err(S8Error::SignatureInvalid {
            reason: format!(
                "invalid Ed25519 hex signature length: expected 128 chars, got {}",
                bytes.len()
            ),
        });
    }
    let mut out = [0u8; 64];
    let (pairs, _) = bytes.as_chunks::<2>();
    for (idx, chunk) in pairs.iter().enumerate() {
        let hi = decode_hex_nibble(chunk[0]).ok_or_else(|| S8Error::SignatureInvalid {
            reason: "invalid hex character in Ed25519 signature".to_string(),
        })?;
        let lo = decode_hex_nibble(chunk[1]).ok_or_else(|| S8Error::SignatureInvalid {
            reason: "invalid hex character in Ed25519 signature".to_string(),
        })?;
        out[idx] = (hi << 4) | lo;
    }
    Ok(out)
}

fn encode_bytes_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &b in bytes {
        out.push(HEX[(b >> 4) as usize] as char);
        out.push(HEX[(b & 0x0f) as usize] as char);
    }
    out
}

/// Strict pure-Rust standard Base64 decoder restricted to exact 64-byte Ed25519 signatures.
fn decode_base64_64(input: &str) -> Result<[u8; 64], S8Error> {
    // 64 bytes in standard Base64 is either 88 chars (with "==") or 86 chars (unpadded).
    let stripped = match input.len() {
        88 => {
            if !input.ends_with("==") {
                return Err(S8Error::SignatureInvalid {
                    reason: "invalid Base64 padding in Ed25519 signature".to_string(),
                });
            }
            &input[..86]
        }
        86 => input,
        other => {
            return Err(S8Error::SignatureInvalid {
                reason: format!(
                    "invalid Ed25519 signature encoding (length {other}; expected 128 hex or 86/88 Base64 chars)"
                ),
            });
        }
    };

    let mut out = Vec::with_capacity(64);
    let raw = stripped.as_bytes();
    let full_groups = raw.len() / 4; // 21 groups -> 63 bytes

    for group in 0..full_groups {
        let base = group * 4;
        let a = decode_b64_char(raw[base])?;
        let b = decode_b64_char(raw[base + 1])?;
        let c = decode_b64_char(raw[base + 2])?;
        let d = decode_b64_char(raw[base + 3])?;
        out.push((a << 2) | (b >> 4));
        out.push((b << 4) | (c >> 2));
        out.push((c << 6) | d);
    }

    // Final 2 Base64 chars encode the 64th byte (6 + 2 bits; lower 4 bits must be 0).
    let a = decode_b64_char(raw[84])?;
    let b = decode_b64_char(raw[85])?;
    if (b & 0x0f) != 0 {
        return Err(S8Error::SignatureInvalid {
            reason: "non-canonical trailing bits in Base64 Ed25519 signature".to_string(),
        });
    }
    out.push((a << 2) | (b >> 4));

    out.try_into().map_err(|_| S8Error::SignatureInvalid {
        reason: "decoded Base64 signature is not 64 bytes".to_string(),
    })
}

fn decode_b64_char(c: u8) -> Result<u8, S8Error> {
    match c {
        b'A'..=b'Z' => Ok(c - b'A'),
        b'a'..=b'z' => Ok(c - b'a' + 26),
        b'0'..=b'9' => Ok(c - b'0' + 52),
        b'+' => Ok(62),
        b'/' => Ok(63),
        _ => Err(S8Error::SignatureInvalid {
            reason: "invalid Base64 character in Ed25519 signature".to_string(),
        }),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn official_verifying_key_is_valid_lowercase_hex_and_non_weak() {
        assert_eq!(OFFICIAL_VERIFYING_KEY_HEX.len(), 64);
        assert!(
            OFFICIAL_VERIFYING_KEY_HEX
                .bytes()
                .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f')),
            "OFFICIAL_VERIFYING_KEY_HEX must be 64 lowercase hex characters"
        );
        let vk = official_verifying_key().expect("official verifying key must parse");
        assert!(!vk.is_weak());
    }
}
