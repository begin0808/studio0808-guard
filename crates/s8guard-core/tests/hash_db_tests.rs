// SPDX-License-Identifier: MPL-2.0

//! Integration and unit tests for `s8guard_core::hash_db` (streaming SHA-256,
//! Bloom Filter, SQLite exact table, and Kill-Switch emergency whitelist).

use std::io::{self, Read};
use std::sync::Arc;
use std::thread;

use s8guard_core::{
    decode_hex, encode_hex, hash_bytes, hash_reader, hash_reader_counted, parse_hash_line,
    BloomFilter, HashLookupOutcome, HashRecord, Sha256Digest, SignatureHashStore,
    DEFAULT_FALSE_POSITIVE_RATE, HASH_READ_BUFFER_SIZE,
};
use s8guard_types::{S8Error, ThreatSeverity};
use tempfile::tempdir;

/// Deterministic synthetic 32-byte digest generator using domain-separated SHA-256.
fn synthetic_digest(domain: &str, index: u64) -> [u8; 32] {
    let mut input = Vec::with_capacity(domain.len() + 8);
    input.extend_from_slice(domain.as_bytes());
    input.extend_from_slice(&index.to_le_bytes());
    hash_bytes(&input).into_bytes()
}

/// Custom `Read` adapter that returns odd-sized chunks and injects `Interrupted`
/// errors to exercise the streaming SHA-256 loop thoroughly.
struct ChunkyInterruptingReader<'a> {
    data: &'a [u8],
    offset: usize,
    step: usize,
}

impl<'a> ChunkyInterruptingReader<'a> {
    fn new(data: &'a [u8]) -> Self {
        Self {
            data,
            offset: 0,
            step: 0,
        }
    }
}

impl Read for ChunkyInterruptingReader<'_> {
    fn read(&mut self, buf: &mut [u8]) -> io::Result<usize> {
        self.step += 1;
        if self.step.is_multiple_of(5) {
            return Err(io::Error::new(
                io::ErrorKind::Interrupted,
                "simulated eintr",
            ));
        }
        if self.offset >= self.data.len() {
            return Ok(0);
        }
        let max_chunk = (buf.len()).min(13_337);
        let remaining = self.data.len() - self.offset;
        let to_copy = max_chunk.min(remaining);
        buf[..to_copy].copy_from_slice(&self.data[self.offset..self.offset + to_copy]);
        self.offset += to_copy;
        Ok(to_copy)
    }
}

#[test]
fn streaming_sha256_matches_nist_vectors_and_large_multi_chunk_stream() {
    // NIST FIPS 180-4 empty string test vector.
    let empty_digest = hash_bytes(b"");
    assert_eq!(
        empty_digest.to_hex(),
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
    );

    // NIST FIPS 180-4 "abc" test vector.
    let abc_digest = hash_bytes(b"abc");
    assert_eq!(
        abc_digest.to_hex(),
        "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
    );

    // Multi-chunk stream (> 3x 64 KiB) with EINTR retries.
    let payload_len = HASH_READ_BUFFER_SIZE * 3 + 12_345;
    let payload: Vec<u8> = (0..payload_len)
        .map(|i| ((i * 31 + 17) & 0xff) as u8)
        .collect();
    let expected = hash_bytes(&payload);

    let mut reader = ChunkyInterruptingReader::new(&payload);
    let (streamed, counted) = hash_reader_counted(&mut reader).expect("streaming sha256");
    assert_eq!(streamed, expected);
    assert_eq!(counted, payload_len as u64);

    let mut cursor = io::Cursor::new(&payload);
    let streamed_simple = hash_reader(&mut cursor).expect("hash_reader");
    assert_eq!(streamed_simple, expected);
}

#[test]
fn sha256_hex_encoding_decoding_and_error_handling() {
    let raw = synthetic_digest("hex-test", 42);
    let hex_lower = encode_hex(&raw);
    assert_eq!(hex_lower.len(), 64);
    assert_eq!(decode_hex(&hex_lower).expect("decode lower"), raw);

    let hex_upper_padded = format!("  {} \n", hex_lower.to_ascii_uppercase());
    assert_eq!(
        Sha256Digest::from_hex(&hex_upper_padded)
            .expect("decode upper")
            .into_bytes(),
        raw
    );

    // Reject wrong length and invalid characters.
    assert!(matches!(decode_hex("deadbeef"), Err(S8Error::Database(_))));
    let bad_char = format!("{}g", "a".repeat(63));
    assert!(matches!(decode_hex(&bad_char), Err(S8Error::Database(_))));
}

#[test]
fn bloom_filter_sizing_matches_memory_budget_for_one_million_items() {
    let filter = BloomFilter::with_rate(1_000_000, DEFAULT_FALSE_POSITIVE_RATE);
    let stats = filter.stats();

    // 1M items at 0.1% FP rate requires ~1.8 MB (~1.71 MiB).
    assert!(
        stats.memory_bytes >= 1_600_000 && stats.memory_bytes <= 2_000_000,
        "unexpected Bloom Filter memory footprint: {} bytes",
        stats.memory_bytes
    );
    assert_eq!(stats.num_hashes, 10);
    assert_eq!(stats.target_capacity, 1_000_000);
}

#[test]
fn bloom_and_sqlite_1000_malicious_10000_clean_and_killswitch_override() {
    let store = SignatureHashStore::open_in_memory().expect("open in-memory hash store");

    // 1. Batch-import 1,000 synthetic malicious SHA-256 hashes.
    let severities = [
        ThreatSeverity::Low,
        ThreatSeverity::Medium,
        ThreatSeverity::High,
        ThreatSeverity::Critical,
    ];
    let records: Vec<HashRecord> = (0..1_000u64)
        .map(|i| {
            HashRecord::new(
                synthetic_digest("malicious", i),
                format!("Synthetic.Threat.{i:04}"),
                severities[(i as usize) % severities.len()],
            )
        })
        .collect();

    let imported = store
        .import_malicious_hashes(&records)
        .expect("import 1,000 malicious hashes");
    assert_eq!(imported, 1_000);
    assert_eq!(store.malicious_count().expect("malicious count"), 1_000);

    // 2. Every single one of the 1,000 malicious hashes must match with exact metadata.
    for (i, rec) in records.iter().enumerate() {
        let outcome = store.lookup(&rec.sha256).expect("lookup malicious");
        match outcome {
            HashLookupOutcome::Malicious(hit) => {
                assert_eq!(hit.sha256, rec.sha256);
                assert_eq!(hit.threat_name, rec.threat_name);
                assert_eq!(hit.severity, rec.severity);
            }
            other => panic!("expected malicious hit for index {i}, got {other:?}"),
        }
    }

    // 3. Query 10,000 random-derived clean hashes: 100% must return Clean/None,
    //    and RAM Bloom Filter must short-circuit ~99.9% of SQLite queries.
    store.reset_sqlite_lookup_count();
    for i in 0..10_000u64 {
        let clean_hash = synthetic_digest("clean", i);
        assert_eq!(
            store.lookup(&clean_hash).expect("lookup clean"),
            HashLookupOutcome::Clean
        );
        assert_eq!(
            store
                .lookup_malicious(&clean_hash)
                .expect("lookup_malicious clean"),
            None
        );
    }

    // Note: each iteration called both `lookup` and `lookup_malicious` (20,000 probes total).
    // At 0.1% FP rate, expected SQLite queries is ~20; allow generous headroom (< 200 = <1%).
    let sqlite_hits = store.sqlite_lookup_count();
    assert!(
        sqlite_hits < 200,
        "Bloom Filter failed to short-circuit clean queries: {sqlite_hits} SQLite hits out of 20,000"
    );

    // 4. Kill-Switch emergency whitelist must override a confirmed malicious hash.
    let overridden = &records[500];
    store
        .add_killswitch_hash(overridden.sha256)
        .expect("add killswitch hash");
    assert!(store
        .is_killswitch_whitelisted(&overridden.sha256)
        .expect("check killswitch"));
    assert_eq!(
        store.lookup(&overridden.sha256).expect("lookup overridden"),
        HashLookupOutcome::WhitelistedKillSwitch
    );
    assert_eq!(
        store
            .lookup_malicious(&overridden.sha256)
            .expect("lookup_malicious overridden"),
        None
    );

    // Removing from Kill-Switch restores malicious detection immediately.
    assert!(store
        .remove_killswitch_hash(&overridden.sha256)
        .expect("remove killswitch"));
    assert!(matches!(
        store
            .lookup(&overridden.sha256)
            .expect("lookup after removal"),
        HashLookupOutcome::Malicious(hit) if hit.threat_name == overridden.threat_name
    ));
}

#[test]
fn disk_persistence_atomic_replace_and_hash_line_parsing() {
    let dir = tempdir().expect("create tempdir");
    let db_path = dir.path().join("signatures.s8db");

    let h1 = synthetic_digest("persist", 1);
    let h2 = synthetic_digest("persist", 2);
    let h3 = synthetic_digest("persist", 3);

    {
        let store = SignatureHashStore::open(&db_path).expect("open disk store");
        let batch = vec![
            HashRecord::new(h1, "Trojan.Persist.One", ThreatSeverity::High),
            HashRecord::new(h2, "Trojan.Persist.Two", ThreatSeverity::Critical),
        ];
        store.import_malicious_hashes(&batch).expect("import batch");
        store.add_killswitch_hash(h2).expect("add killswitch");
    }

    // Reopen from disk: both Bloom Filter and Kill-Switch must be automatically hydrated.
    let reopened = SignatureHashStore::open(&db_path).expect("reopen disk store");
    assert_eq!(reopened.malicious_count().expect("count"), 2);
    assert_eq!(reopened.killswitch_count().expect("ks count"), 1);
    assert!(matches!(
        reopened.lookup(&h1).expect("lookup h1"),
        HashLookupOutcome::Malicious(hit) if hit.threat_name == "Trojan.Persist.One"
    ));
    assert_eq!(
        reopened.lookup(&h2).expect("lookup h2 whitelisted"),
        HashLookupOutcome::WhitelistedKillSwitch
    );

    // Atomic replacement clears old hashes and rebuilds Bloom cleanly.
    let replacement = vec![HashRecord::new(
        h3,
        "Worm.Replaced.Three",
        ThreatSeverity::Medium,
    )];
    let replaced_count = reopened
        .replace_malicious_hashes(&replacement)
        .expect("replace malicious hashes");
    assert_eq!(replaced_count, 1);
    assert_eq!(
        reopened.lookup(&h1).expect("old h1 removed"),
        HashLookupOutcome::Clean
    );
    assert!(matches!(
        reopened.lookup(&h3).expect("new h3 present"),
        HashLookupOutcome::Malicious(hit) if hit.threat_name == "Worm.Replaced.Three"
    ));

    // Explicit Bloom rebuild works and preserves exact count.
    let rebuilt_stats = reopened
        .rebuild_bloom_filter()
        .expect("rebuild bloom filter");
    assert_eq!(rebuilt_stats.item_count, 1);

    // Replace Kill-Switch whitelist atomically.
    let ks_count = reopened
        .replace_killswitch_whitelist([h3])
        .expect("replace killswitch");
    assert_eq!(ks_count, 1);
    assert!(!reopened.is_killswitch_whitelisted(&h2).expect("h2 removed"));
    assert_eq!(
        reopened.lookup(&h3).expect("h3 now whitelisted"),
        HashLookupOutcome::WhitelistedKillSwitch
    );

    // Text bundle line parser (`sha256_hex|threat_name|severity`).
    let line = format!("{}|Ransom.Test.Family|Critical", encode_hex(&h1));
    let parsed = parse_hash_line(&line).expect("parse valid hash line");
    assert_eq!(parsed.sha256, h1);
    assert_eq!(parsed.threat_name, "Ransom.Test.Family");
    assert_eq!(parsed.severity, ThreatSeverity::Critical);

    let numeric_line = format!("{}|PUA.Numeric|2", encode_hex(&h2));
    assert_eq!(
        parse_hash_line(&numeric_line)
            .expect("parse numeric severity")
            .severity,
        ThreatSeverity::Medium
    );

    assert!(parse_hash_line("missing_fields").is_err());
    assert!(parse_hash_line(&format!("{}||High", encode_hex(&h1))).is_err());
    assert!(parse_hash_line(&format!("{}|Name|UnknownSev", encode_hex(&h1))).is_err());
    assert!(parse_hash_line(&format!("{}|Name|High|Extra", encode_hex(&h1))).is_err());
}

#[test]
fn signature_hash_store_is_send_sync_and_safe_under_concurrent_reads() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<SignatureHashStore>();

    let store = Arc::new(SignatureHashStore::open_in_memory().expect("open store"));
    let records: Vec<HashRecord> = (0..100u64)
        .map(|i| {
            HashRecord::new(
                synthetic_digest("concurrent-mal", i),
                format!("Concurrent.Mal.{i}"),
                ThreatSeverity::High,
            )
        })
        .collect();
    store
        .import_malicious_hashes(&records)
        .expect("import records");

    let mut handles = Vec::new();
    for worker in 0..4u64 {
        let store_clone = Arc::clone(&store);
        handles.push(thread::spawn(move || {
            for i in 0..100u64 {
                let hit = store_clone
                    .lookup(&synthetic_digest("concurrent-mal", i))
                    .expect("concurrent mal lookup");
                assert!(matches!(hit, HashLookupOutcome::Malicious(_)));

                let clean = store_clone
                    .lookup(&synthetic_digest("concurrent-clean", worker * 1_000 + i))
                    .expect("concurrent clean lookup");
                assert_eq!(clean, HashLookupOutcome::Clean);
            }
        }));
    }

    for handle in handles {
        handle.join().expect("worker thread completed");
    }
}

#[test]
fn incremental_import_beyond_initial_capacity_auto_rebuilds_bloom_without_false_negatives() {
    let store = SignatureHashStore::open_in_memory().expect("open store");

    // First small batch allocates minimum Bloom capacity (1,024).
    let first_batch: Vec<HashRecord> = (0..100u64)
        .map(|i| {
            HashRecord::new(
                synthetic_digest("grow-first", i),
                format!("Grow.First.{i}"),
                ThreatSeverity::Low,
            )
        })
        .collect();
    store
        .import_malicious_hashes(&first_batch)
        .expect("import first batch");
    let stats_before = store.bloom_stats().expect("stats before");
    assert_eq!(stats_before.target_capacity, 1024);

    // Second batch pushes total rows to 1,600 > 1,024, triggering automatic Bloom rebuild.
    let second_batch: Vec<HashRecord> = (0..1_500u64)
        .map(|i| {
            HashRecord::new(
                synthetic_digest("grow-second", i),
                format!("Grow.Second.{i}"),
                ThreatSeverity::High,
            )
        })
        .collect();
    store
        .import_malicious_hashes(&second_batch)
        .expect("import second batch");

    let stats_after = store.bloom_stats().expect("stats after");
    assert_eq!(stats_after.item_count, 1_600);
    assert!(stats_after.target_capacity >= 1_600);

    // Zero false negatives across both batches.
    for rec in first_batch.iter().chain(second_batch.iter()) {
        assert!(matches!(
            store.lookup(&rec.sha256).expect("lookup grown"),
            HashLookupOutcome::Malicious(hit) if hit.threat_name == rec.threat_name
        ));
    }
}
