// SPDX-License-Identifier: MPL-2.0

//! Streaming SHA-256 hashing utilities with fixed-size 64 KiB read buffering.

use std::fmt;
use std::io::{self, Read};

use s8guard_types::S8Error;
use sha2::{Digest, Sha256};

/// Fixed streaming read buffer size (64 KiB) to avoid loading large files into RAM.
pub const HASH_READ_BUFFER_SIZE: usize = 64 * 1024;

/// A 256-bit (32-byte) SHA-256 cryptographic digest.
#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct Sha256Digest([u8; 32]);

impl Sha256Digest {
    /// Constructs a digest directly from its raw 32-byte representation.
    #[must_use]
    pub const fn from_bytes(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }

    /// Returns the raw 32-byte SHA-256 digest.
    #[must_use]
    pub const fn as_bytes(&self) -> &[u8; 32] {
        &self.0
    }

    /// Consumes the digest and returns its raw 32-byte array.
    #[must_use]
    pub const fn into_bytes(self) -> [u8; 32] {
        self.0
    }

    /// Encodes the digest as a 64-character lowercase hexadecimal string.
    #[must_use]
    pub fn to_hex(&self) -> String {
        encode_hex(&self.0)
    }

    /// Parses a 64-character hexadecimal string (case-insensitive) into a [`Sha256Digest`].
    pub fn from_hex(hex: &str) -> Result<Self, S8Error> {
        decode_hex(hex).map(Self)
    }
}

impl From<[u8; 32]> for Sha256Digest {
    fn from(bytes: [u8; 32]) -> Self {
        Self(bytes)
    }
}

impl AsRef<[u8]> for Sha256Digest {
    fn as_ref(&self) -> &[u8] {
        &self.0
    }
}

impl fmt::Display for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_hex())
    }
}

impl fmt::Debug for Sha256Digest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Sha256Digest({})", self.to_hex())
    }
}

/// Computes the SHA-256 digest of an in-memory byte slice.
#[must_use]
pub fn hash_bytes(bytes: &[u8]) -> Sha256Digest {
    let mut hasher = Sha256::new();
    hasher.update(bytes);
    let raw: [u8; 32] = hasher.finalize().into();
    Sha256Digest(raw)
}

/// Computes the SHA-256 digest of any [`Read`] stream using a fixed 64 KiB buffer.
///
/// Retries automatically on `ErrorKind::Interrupted`.
pub fn hash_reader<R: Read>(reader: &mut R) -> Result<Sha256Digest, S8Error> {
    let (digest, _bytes_read) = hash_reader_counted(reader)?;
    Ok(digest)
}

/// Computes the SHA-256 digest and total byte count of a [`Read`] stream using
/// a fixed 64 KiB heap buffer, avoiding stack blowup and full-file RAM spikes.
pub fn hash_reader_counted<R: Read>(reader: &mut R) -> Result<(Sha256Digest, u64), S8Error> {
    let mut hasher = Sha256::new();
    let mut buffer = vec![0u8; HASH_READ_BUFFER_SIZE];
    let mut total_bytes: u64 = 0;

    loop {
        match reader.read(&mut buffer) {
            Ok(0) => break,
            Ok(n) => {
                if let Some(chunk) = buffer.get(..n) {
                    hasher.update(chunk);
                    total_bytes = total_bytes.saturating_add(n as u64);
                }
            }
            Err(err) if err.kind() == io::ErrorKind::Interrupted => continue,
            Err(err) => return Err(S8Error::Io(err)),
        }
    }

    let raw: [u8; 32] = hasher.finalize().into();
    Ok((Sha256Digest(raw), total_bytes))
}

/// Encodes a 32-byte SHA-256 array into a 64-character lowercase hex string.
#[must_use]
pub fn encode_hex(bytes: &[u8; 32]) -> String {
    const HEX_LOWER: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(64);
    for &byte in bytes {
        let high = usize::from(byte >> 4);
        let low = usize::from(byte & 0x0f);
        out.push(char::from(HEX_LOWER[high]));
        out.push(char::from(HEX_LOWER[low]));
    }
    out
}

/// Decodes a 64-character hexadecimal string into a raw 32-byte SHA-256 array.
pub fn decode_hex(hex: &str) -> Result<[u8; 32], S8Error> {
    let trimmed = hex.trim();
    if trimmed.len() != 64 {
        return Err(S8Error::Database(format!(
            "invalid SHA-256 hex length: expected 64 characters, got {}",
            trimmed.len()
        )));
    }

    let mut out = [0u8; 32];
    let raw = trimmed.as_bytes();
    for (idx, slot) in out.iter_mut().enumerate() {
        let hi_byte = raw
            .get(idx * 2)
            .copied()
            .ok_or_else(|| S8Error::Database("unexpected end of SHA-256 hex input".to_string()))?;
        let lo_byte = raw
            .get(idx * 2 + 1)
            .copied()
            .ok_or_else(|| S8Error::Database("unexpected end of SHA-256 hex input".to_string()))?;

        let hi = decode_nibble(hi_byte)?;
        let lo = decode_nibble(lo_byte)?;
        *slot = (hi << 4) | lo;
    }

    Ok(out)
}

fn decode_nibble(byte: u8) -> Result<u8, S8Error> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        b'A'..=b'F' => Ok(byte - b'A' + 10),
        other => Err(S8Error::Database(format!(
            "invalid hexadecimal character byte 0x{other:02x} in SHA-256"
        ))),
    }
}
