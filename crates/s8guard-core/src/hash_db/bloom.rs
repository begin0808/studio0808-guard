// SPDX-License-Identifier: MPL-2.0

//! Pure-Rust memory-efficient Bloom Filter tuned for 256-bit SHA-256 signatures.
//!
//! At 1,000,000 entries and a 0.1% (`0.001`) target false-positive rate, the bitset
//! occupies ~1.8 MB of RAM and rejects 99.9% of clean files in O(1) time without
//! touching disk-backed SQLite.

/// Default target false-positive rate (0.1%).
pub const DEFAULT_FALSE_POSITIVE_RATE: f64 = 0.001;

/// Minimum logical item capacity allocated for a non-empty Bloom Filter.
pub const MIN_BLOOM_ITEMS: usize = 1024;

/// Hard upper bound on Bloom Filter bit count (~128 MiB) to guard against
/// pathological memory allocation from corrupted metadata.
const MAX_BLOOM_BITS: usize = 1024 * 1024 * 1024;

/// Diagnostic statistics describing the current state of the in-memory Bloom Filter.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BloomStats {
    /// Total number of allocated bits.
    pub bit_len: usize,
    /// Heap memory consumed by the bitset in bytes.
    pub memory_bytes: usize,
    /// Number of hash probes per lookup (`k`).
    pub num_hashes: u32,
    /// Number of items currently inserted into the filter.
    pub item_count: usize,
    /// Target item capacity the filter was sized for.
    pub target_capacity: usize,
}

/// Space-efficient, zero-`unsafe` Bloom Filter specialized for 32-byte SHA-256 digests.
#[derive(Debug, Clone)]
pub struct BloomFilter {
    words: Vec<u64>,
    num_bits: usize,
    num_hashes: u32,
    item_count: usize,
    target_capacity: usize,
    target_fp_rate: f64,
}

impl BloomFilter {
    /// Creates an empty Bloom Filter that allocates zero heap bytes and reports
    /// `false` for all lookups until items are inserted.
    #[must_use]
    pub fn empty(false_positive_rate: f64) -> Self {
        Self {
            words: Vec::new(),
            num_bits: 0,
            num_hashes: 0,
            item_count: 0,
            target_capacity: 0,
            target_fp_rate: clamp_fp_rate(false_positive_rate),
        }
    }

    /// Allocates a Bloom Filter sized for `expected_items` at `false_positive_rate`.
    ///
    /// Uses optimal bit count `m = ceil(-n * ln(p) / (ln 2)^2)` and optimal probe
    /// count `k = round((m / n) * ln 2)`.
    #[must_use]
    pub fn with_rate(expected_items: usize, false_positive_rate: f64) -> Self {
        let fp = clamp_fp_rate(false_positive_rate);
        let capacity = expected_items.max(MIN_BLOOM_ITEMS);
        let ln2 = std::f64::consts::LN_2;

        let raw_bits = (-(capacity as f64) * fp.ln() / (ln2 * ln2)).ceil();
        let clamped_bits = if raw_bits.is_finite() && raw_bits > 64.0 {
            (raw_bits as usize).clamp(64, MAX_BLOOM_BITS)
        } else {
            64
        };

        let word_count = clamped_bits.div_ceil(64);
        let num_bits = word_count.saturating_mul(64);

        let optimal_k = ((num_bits as f64 / capacity as f64) * ln2).round();
        let num_hashes = if optimal_k.is_finite() && optimal_k >= 1.0 {
            (optimal_k as u32).clamp(1, 32)
        } else {
            1
        };

        Self {
            words: vec![0u64; word_count],
            num_bits,
            num_hashes,
            item_count: 0,
            target_capacity: capacity,
            target_fp_rate: fp,
        }
    }

    /// Inserts a 32-byte SHA-256 digest into the Bloom Filter.
    ///
    /// If the filter was previously empty, initializes it with default minimum
    /// capacity so an inserted digest is never silently dropped.
    pub fn insert(&mut self, digest: &[u8; 32]) {
        if self.num_bits == 0 {
            *self = Self::with_rate(MIN_BLOOM_ITEMS, self.target_fp_rate);
        }

        let (h1, h2) = derive_hash_pair(digest);
        let bits_u64 = self.num_bits as u64;

        for i in 0..self.num_hashes {
            let idx = probe_index(h1, h2, i, bits_u64);
            let word_idx = idx / 64;
            let bit_mask = 1u64 << (idx % 64);
            if let Some(word) = self.words.get_mut(word_idx) {
                *word |= bit_mask;
            }
        }

        self.item_count = self.item_count.saturating_add(1);
    }

    /// Tests whether `digest` *may* be present in the set.
    ///
    /// - Returns `false`: guaranteed **absent** (zero false negatives).
    /// - Returns `true`: probably present (verify against SQLite to eliminate ~0.1% FPs).
    #[must_use]
    pub fn contains(&self, digest: &[u8; 32]) -> bool {
        if self.num_bits == 0 || self.item_count == 0 {
            return false;
        }

        let (h1, h2) = derive_hash_pair(digest);
        let bits_u64 = self.num_bits as u64;

        for i in 0..self.num_hashes {
            let idx = probe_index(h1, h2, i, bits_u64);
            let word_idx = idx / 64;
            let bit_mask = 1u64 << (idx % 64);
            let is_set = self
                .words
                .get(word_idx)
                .map(|word| (*word & bit_mask) != 0)
                .unwrap_or(false);
            if !is_set {
                return false;
            }
        }

        true
    }

    /// Returns `true` when the number of inserted items has exceeded the filter's
    /// target capacity and a rebuild is recommended to preserve the target FP rate.
    #[must_use]
    pub fn needs_rebuild(&self) -> bool {
        self.item_count > self.target_capacity
    }

    /// Returns diagnostic sizing and fill statistics for this filter.
    #[must_use]
    pub fn stats(&self) -> BloomStats {
        BloomStats {
            bit_len: self.num_bits,
            memory_bytes: self.words.len().saturating_mul(std::mem::size_of::<u64>()),
            num_hashes: self.num_hashes,
            item_count: self.item_count,
            target_capacity: self.target_capacity,
        }
    }
}

fn clamp_fp_rate(fp: f64) -> f64 {
    if fp.is_finite() {
        fp.clamp(1e-7, 0.5)
    } else {
        DEFAULT_FALSE_POSITIVE_RATE
    }
}

/// Derives two well-mixed 64-bit hashes from all 32 bytes of a SHA-256 digest.
///
/// Mixing all four 64-bit lanes ensures uniform bit distribution even for synthetic
/// test digests with low-entropy patterns.
fn derive_hash_pair(digest: &[u8; 32]) -> (u64, u64) {
    let w0 = u64::from_le_bytes([
        digest[0], digest[1], digest[2], digest[3], digest[4], digest[5], digest[6], digest[7],
    ]);
    let w1 = u64::from_le_bytes([
        digest[8], digest[9], digest[10], digest[11], digest[12], digest[13], digest[14],
        digest[15],
    ]);
    let w2 = u64::from_le_bytes([
        digest[16], digest[17], digest[18], digest[19], digest[20], digest[21], digest[22],
        digest[23],
    ]);
    let w3 = u64::from_le_bytes([
        digest[24], digest[25], digest[26], digest[27], digest[28], digest[29], digest[30],
        digest[31],
    ]);

    let h1 = splitmix64(w0 ^ splitmix64(w2.wrapping_add(0x9e37_79b9_7f4a_7c15)));
    let h2 = splitmix64(w1 ^ splitmix64(w3.wrapping_add(0xbf58_476d_1ce4_e5b9))) | 1;
    (h1, h2)
}

/// Enhanced double hashing (Dillinger & Manolios): `h1 + i*h2 + i^2` followed by
/// final avalanche mixing to avoid stride correlation on power-of-two/64-aligned sizes.
fn probe_index(h1: u64, h2: u64, i: u32, num_bits: u64) -> usize {
    let i64 = u64::from(i);
    let combined = h1
        .wrapping_add(i64.wrapping_mul(h2))
        .wrapping_add(i64.wrapping_mul(i64));
    let mixed = splitmix64(combined);
    (mixed % num_bits) as usize
}

fn splitmix64(mut x: u64) -> u64 {
    x = x.wrapping_add(0x9e37_79b9_7f4a_7c15);
    x = (x ^ (x >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    x = (x ^ (x >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    x ^ (x >> 31)
}
