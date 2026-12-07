// SPDX-License-Identifier: MPL-2.0
#![forbid(unsafe_code)]
#![cfg_attr(
    not(test),
    deny(clippy::unwrap_used, clippy::expect_used, clippy::panic, clippy::todo)
)]

//! Privacy-preserving SHA-256 cloud reputation lookup client with
//! `offline_mode` hard short-circuit for Studio0808 Guard (FC-11).
//!
//! Red Line 4 guarantees:
//! - **Offline hard gate**: with `offline_mode == true` every entry point returns
//!   [`CloudVerdict::OfflineSkipped`] as its first statement (zero DNS lookups,
//!   zero sockets, zero packets).
//! - **Zero-PII by construction**: requests are built only from [`Sha256Hex`]
//!   (strict `^[0-9a-f]{64}$`) and [`CloudFileType`] (`pe` / `script`). No path,
//!   file content, user name, host name or hardware ID ever leaves the machine;
//!   the User-Agent is a fixed product string and redirects are disabled.
//! - **Graceful degradation**: one 1500 ms budget per query across all providers,
//!   circuit breakers after failures, and [`CloudVerdict::Unavailable`] instead of
//!   errors, so scans are never interrupted or slowed down by the network.
//! - **Cheap**: thread-safe LRU cache (10,000 entries, 6 h TTL), in-flight request
//!   de-duplication, and batch lookups of up to [`MAX_BATCH_SIZE`] hashes.
//! - **Optional BYOK providers**: abuse.ch MalwareBazaar and VirusTotal v3 hash
//!   lookups using the user's own zeroizing, `Debug`-masked API keys, each sent only
//!   to its own provider.

pub mod cache;
pub mod client;
pub mod error;
pub mod hash;
pub mod providers;
#[cfg(any(test, feature = "test-util"))]
pub mod testing;
pub mod verdict;

pub use cache::LruTtlCache;
pub use client::{
    CloudClientOptions, CloudClientStats, CloudReputationClient, DEFAULT_CACHE_CAPACITY,
    DEFAULT_CACHE_TTL, DEFAULT_FAILURE_COOLDOWN, DEFAULT_HIT_CACHE_TTL,
    DEFAULT_MALWAREBAZAAR_ENDPOINT, DEFAULT_REQUEST_TIMEOUT, DEFAULT_VIRUSTOTAL_ENDPOINT,
    DEFAULT_VT_REQUESTS_PER_MINUTE, MAX_BATCH_SIZE, USER_AGENT,
};
pub use error::CloudError;
pub use hash::{
    classify_for_cloud, CloudFileType, Sha256Hex, NEVER_QUERY_EXTENSIONS, SCRIPT_EXTENSIONS,
    SHA256_HEX_LEN,
};
pub use verdict::{CloudProvider, CloudVerdict, UnavailableReason};
