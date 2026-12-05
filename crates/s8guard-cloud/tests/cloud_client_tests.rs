// SPDX-License-Identifier: MPL-2.0

//! FC-11 acceptance tests for `s8guard-cloud` against a hermetic loopback mock server.
//!
//! 1. `offline_mode = true` ??10+ queries, mock server sees exactly 0 connections.
//! 2. LRU cache + in-flight de-duplication ??one HTTP request per hash.
//! 3. Closed / hanging / 5xx upstream ??graceful `Unavailable` within the 1500 ms budget.
//! 4. Non-64-hex input (paths, uppercase) rejected locally before any packet.
//! 5. Wire privacy: body = hashes + type codes only, fixed UA, no PII headers.
//! 6. Batch limits, Kill-Switch priority, and BYOK MalwareBazaar / VirusTotal.

use std::collections::HashMap;
use std::sync::{Arc, Barrier};
use std::time::{Duration, Instant};

use s8guard_cloud::testing::{MockHttpServer, MockResponse, RecordedRequest};
use s8guard_cloud::{
    CloudClientOptions, CloudError, CloudFileType, CloudProvider, CloudReputationClient,
    CloudVerdict, Sha256Hex, UnavailableReason, MAX_BATCH_SIZE, USER_AGENT,
};
use s8guard_types::{ApiKey, AppConfig, CloudByokConfig, ThreatSeverity};

fn hash_of(c: char) -> Sha256Hex {
    Sha256Hex::parse(&c.to_string().repeat(64)).expect("valid test hash")
}

/// Edge Worker mock: answers each requested hash from `table` (default `unknown`).
fn edge_handler(
    table: HashMap<String, &'static str>,
) -> impl Fn(&RecordedRequest) -> MockResponse + Send + Sync + 'static {
    move |req: &RecordedRequest| {
        let parsed: serde_json::Value =
            serde_json::from_slice(&req.body).unwrap_or(serde_json::Value::Null);
        let items = parsed
            .get("items")
            .and_then(|v| v.as_array())
            .cloned()
            .unwrap_or_default();
        let results: Vec<serde_json::Value> = items
            .iter()
            .filter_map(|item| item.get("sha256").and_then(|v| v.as_str()))
            .map(|sha| match table.get(sha).copied().unwrap_or("unknown") {
                "malicious" => serde_json::json!({
                    "sha256": sha, "status": "malicious",
                    "threat_name": "Trojan.Test.EdgeIoc", "severity": "critical"
                }),
                status => serde_json::json!({ "sha256": sha, "status": status }),
            })
            .collect();
        MockResponse::json(200, serde_json::json!({ "results": results }).to_string())
    }
}

fn online_config(edge_base: &str) -> AppConfig {
    AppConfig {
        offline_mode: false,
        cloud_endpoint_url: format!("{edge_base}/v1/reputation"),
        ..AppConfig::default()
    }
}

fn fast_options() -> CloudClientOptions {
    CloudClientOptions {
        failure_cooldown: Duration::from_secs(30),
        ..CloudClientOptions::default()
    }
}

#[test]
fn offline_mode_hard_short_circuit_sends_zero_packets() {
    let server = MockHttpServer::start(edge_handler(HashMap::new())).expect("mock server");
    let byok = MockHttpServer::start(|_req: &RecordedRequest| {
        MockResponse::json(200, r#"{"query_status":"ok","data":[{"signature":"X"}]}"#)
    })
    .expect("byok mock");

    let mut config = online_config(&server.base_url());
    config.offline_mode = true;
    config.cloud_byok = CloudByokConfig {
        malwarebazaar_api_key: Some(ApiKey::new("mb-key").expect("key")),
        virustotal_api_key: Some(ApiKey::new("vt-key").expect("key")),
    };
    let options = CloudClientOptions {
        malwarebazaar_endpoint: format!("{}/api/v1/", byok.base_url()),
        virustotal_endpoint: format!("{}/api/v3/files", byok.base_url()),
        ..fast_options()
    };
    let client = CloudReputationClient::new(&config, options).expect("client");

    for i in 0..10u8 {
        let digest = [i; 32];
        let hash = Sha256Hex::from_digest(&digest);
        assert_eq!(
            client.query(&hash, CloudFileType::Pe),
            CloudVerdict::OfflineSkipped
        );
    }
    // Even invalid input is short-circuited before validation when offline.
    assert_eq!(
        client.query_str("C:\\Users\\secret.exe", "pe"),
        Ok(CloudVerdict::OfflineSkipped)
    );
    let batch = client
        .query_batch(&vec![(hash_of('a'), CloudFileType::Pe); 3])
        .expect("offline batch");
    assert!(batch.iter().all(|v| *v == CloudVerdict::OfflineSkipped));

    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(
        server.connection_count(),
        0,
        "offline: zero TCP connections"
    );
    assert_eq!(server.request_count(), 0, "offline: zero HTTP requests");
    assert_eq!(byok.connection_count(), 0, "offline: zero BYOK connections");
    let stats = client.stats();
    assert_eq!(stats.network_requests, 0);
    assert_eq!(stats.offline_skips, 14);

    // Hot toggle: online ??one request; back offline ??no further packets.
    client.apply_config(&AppConfig {
        offline_mode: false,
        cloud_byok: CloudByokConfig::default(),
        ..config.clone()
    });
    assert_eq!(
        client.query(&hash_of('b'), CloudFileType::Pe),
        CloudVerdict::Unknown
    );
    assert_eq!(server.request_count(), 1);
    client.apply_config(&AppConfig {
        offline_mode: true,
        cloud_byok: CloudByokConfig::default(),
        ..config
    });
    for _ in 0..10 {
        assert_eq!(
            client.query(&hash_of('c'), CloudFileType::Pe),
            CloudVerdict::OfflineSkipped
        );
    }
    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.request_count(), 1);
    assert_eq!(server.connection_count(), 1);
}

#[test]
fn lru_cache_and_inflight_dedup_send_one_request_per_hash() {
    let mut table = HashMap::new();
    table.insert("b".repeat(64), "malicious");
    let server = MockHttpServer::start(edge_handler(table)).expect("mock server");
    let client = CloudReputationClient::new(&online_config(&server.base_url()), fast_options())
        .expect("client");

    // Sequential: same hash twice ??exactly one request.
    let a = hash_of('a');
    assert_eq!(client.query(&a, CloudFileType::Pe), CloudVerdict::Unknown);
    assert_eq!(client.query(&a, CloudFileType::Pe), CloudVerdict::Unknown);
    assert_eq!(server.request_count(), 1);
    assert_eq!(client.stats().cache_hits, 1);

    let b = hash_of('b');
    let expected = CloudVerdict::Malicious {
        threat_name: "Trojan.Test.EdgeIoc".to_string(),
        severity: ThreatSeverity::Critical,
        provider: CloudProvider::Studio0808Edge,
    };
    assert_eq!(client.query(&b, CloudFileType::Pe), expected);
    assert_eq!(client.query(&b, CloudFileType::Pe), expected);
    assert_eq!(server.request_count(), 2);

    // Concurrent: 8 scanner threads hit the same brand-new hash at once ??one request.
    let slow = MockHttpServer::start(|req: &RecordedRequest| {
        let mut resp = edge_handler(HashMap::new())(req);
        resp.delay = Duration::from_millis(300);
        resp
    })
    .expect("slow mock");
    let client = Arc::new(
        CloudReputationClient::new(&online_config(&slow.base_url()), fast_options())
            .expect("client"),
    );
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let client = Arc::clone(&client);
            let barrier = Arc::clone(&barrier);
            std::thread::spawn(move || {
                barrier.wait();
                client.query(&hash_of('d'), CloudFileType::Pe)
            })
        })
        .collect();
    for handle in handles {
        assert_eq!(handle.join().expect("thread"), CloudVerdict::Unknown);
    }
    assert_eq!(slow.request_count(), 1, "in-flight de-duplication");
}

#[test]
fn closed_server_degrades_gracefully_within_budget() {
    let server = MockHttpServer::start(edge_handler(HashMap::new())).expect("mock server");
    let config = online_config(&server.base_url());
    server.shutdown(); // Port now refuses connections.

    let client = CloudReputationClient::new(&config, fast_options()).expect("client");
    let started = Instant::now();
    let verdict = client.query(&hash_of('a'), CloudFileType::Pe);
    let elapsed = started.elapsed();
    assert!(
        matches!(
            verdict,
            CloudVerdict::Unavailable(UnavailableReason::Network | UnavailableReason::Timeout)
        ),
        "unexpected verdict {verdict:?}"
    );
    assert!(
        elapsed <= Duration::from_millis(1500),
        "must return within 1.5 s, took {elapsed:?}"
    );

    // Circuit breaker: further lookups return instantly without touching the network.
    let started = Instant::now();
    for i in 0..20u8 {
        let verdict = client.query(&Sha256Hex::from_digest(&[i; 32]), CloudFileType::Pe);
        assert_eq!(
            verdict,
            CloudVerdict::Unavailable(UnavailableReason::CircuitOpen)
        );
    }
    assert!(started.elapsed() < Duration::from_millis(200));
    assert_eq!(client.stats().network_requests, 1);

    // Unavailable results are never cached: same hash still degrades, not "Unknown".
    assert!(matches!(
        client.query(&hash_of('a'), CloudFileType::Pe),
        CloudVerdict::Unavailable(_)
    ));
}

#[test]
fn hanging_server_times_out_at_1500ms() {
    let server =
        MockHttpServer::start(|_req: &RecordedRequest| MockResponse::hang(Duration::from_secs(5)))
            .expect("hanging mock");
    let client = CloudReputationClient::new(
        &online_config(&server.base_url()),
        CloudClientOptions::default(),
    )
    .expect("client");

    let started = Instant::now();
    let verdict = client.query(&hash_of('a'), CloudFileType::Pe);
    let elapsed = started.elapsed();
    assert_eq!(
        verdict,
        CloudVerdict::Unavailable(UnavailableReason::Timeout)
    );
    assert!(
        elapsed >= Duration::from_millis(1300) && elapsed < Duration::from_millis(2200),
        "timeout should be ~1500 ms, took {elapsed:?}"
    );
    // Breaker open: next query is instant.
    let started = Instant::now();
    assert_eq!(
        client.query(&hash_of('b'), CloudFileType::Pe),
        CloudVerdict::Unavailable(UnavailableReason::CircuitOpen)
    );
    assert!(started.elapsed() < Duration::from_millis(100));
}

#[test]
fn server_error_degrades_and_is_not_cached() {
    let server = MockHttpServer::start(|_req: &RecordedRequest| {
        MockResponse::json(503, r#"{"error":"maintenance"}"#)
    })
    .expect("mock");
    let client = CloudReputationClient::new(
        &online_config(&server.base_url()),
        CloudClientOptions {
            failure_cooldown: Duration::ZERO,
            ..CloudClientOptions::default()
        },
    )
    .expect("client");
    for _ in 0..2 {
        assert_eq!(
            client.query(&hash_of('a'), CloudFileType::Pe),
            CloudVerdict::Unavailable(UnavailableReason::ServerError(503))
        );
    }
    // Zero cooldown + no caching of failures ??both attempts reached the server.
    assert_eq!(server.request_count(), 2);
}

#[test]
fn non_sha256_input_is_rejected_before_any_packet() {
    let server = MockHttpServer::start(edge_handler(HashMap::new())).expect("mock server");
    let client = CloudReputationClient::new(&online_config(&server.base_url()), fast_options())
        .expect("client");

    let bad_inputs = [
        "C:\\Users\\secret.exe".to_string(),
        "/home/alice/.ssh/id_rsa".to_string(),
        "A".repeat(64),
        format!("{}G", "a".repeat(63)),
        "a".repeat(63),
        "a".repeat(65),
        format!(" {}", "a".repeat(64)),
        String::new(),
        format!("C:\\Users\\{}", "x".repeat(55)), // exactly 64 chars
    ];
    for bad in &bad_inputs {
        let err = client
            .query_str(bad, "pe")
            .expect_err("must reject locally");
        assert!(matches!(err, CloudError::InvalidSha256 { .. }));
        assert!(
            !err.to_string().contains("Users"),
            "error must not echo input"
        );
    }
    assert_eq!(
        client.query_str(&"a".repeat(64), "C:\\evil"),
        Err(CloudError::InvalidFileType)
    );

    std::thread::sleep(Duration::from_millis(100));
    assert_eq!(server.connection_count(), 0);
    assert_eq!(client.stats().rejected_inputs, bad_inputs.len() as u64 + 1);

    // A valid lowercase digest does go out.
    assert_eq!(
        client.query_str(&"a".repeat(64), "pe"),
        Ok(CloudVerdict::Unknown)
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn wire_format_carries_only_hash_and_type_with_anonymous_headers() {
    let server = MockHttpServer::start(edge_handler(HashMap::new())).expect("mock server");
    let client = CloudReputationClient::new(&online_config(&server.base_url()), fast_options())
        .expect("client");
    let hash = hash_of('e');
    assert_eq!(
        client.query(&hash, CloudFileType::Script),
        CloudVerdict::Unknown
    );

    let requests = server.requests();
    assert_eq!(requests.len(), 1);
    let req = &requests[0];
    assert_eq!(req.method, "POST");
    assert_eq!(req.path, "/v1/reputation/batch");
    assert_eq!(
        req.body_text(),
        format!(
            r#"{{"items":[{{"sha256":"{}","type":"script"}}]}}"#,
            "e".repeat(64)
        )
    );
    assert_eq!(req.header("user-agent"), Some(USER_AGENT));
    let allowed = [
        "host",
        "user-agent",
        "content-type",
        "accept",
        "content-length",
    ];
    for (name, _) in &req.headers {
        assert!(allowed.contains(&name.as_str()), "unexpected header {name}");
    }

    // No user / host identifiers anywhere on the wire.
    let wire = format!("{:?}{}", req.headers, req.body_text()).to_ascii_lowercase();
    for var in ["USERNAME", "USER", "COMPUTERNAME", "HOSTNAME", "USERDOMAIN"] {
        if let Ok(value) = std::env::var(var) {
            let value = value.trim().to_ascii_lowercase();
            if value.len() >= 3 {
                assert!(!wire.contains(&value), "wire leaks {var}");
            }
        }
    }
}

#[test]
fn batch_query_dedups_respects_limit_and_mixed_statuses() {
    let mut table = HashMap::new();
    table.insert("a".repeat(64), "whitelisted");
    table.insert("b".repeat(64), "malicious");
    let server = MockHttpServer::start(edge_handler(table)).expect("mock server");
    let client = CloudReputationClient::new(&online_config(&server.base_url()), fast_options())
        .expect("client");

    let items = vec![
        (hash_of('a'), CloudFileType::Pe),
        (hash_of('b'), CloudFileType::Pe),
        (hash_of('c'), CloudFileType::Script),
        (hash_of('a'), CloudFileType::Pe),
    ];
    let verdicts = client.query_batch(&items).expect("batch");
    assert_eq!(verdicts.len(), 4);
    assert_eq!(verdicts[0], CloudVerdict::Whitelisted);
    assert!(matches!(verdicts[1], CloudVerdict::Malicious { .. }));
    assert_eq!(verdicts[2], CloudVerdict::Unknown);
    assert_eq!(verdicts[3], CloudVerdict::Whitelisted);

    let requests = server.requests();
    assert_eq!(requests.len(), 1, "one HTTP request for the whole batch");
    let body: serde_json::Value = serde_json::from_slice(&requests[0].body).expect("json");
    assert_eq!(body["items"].as_array().map(Vec::len), Some(3));

    // Second batch fully served from cache.
    assert_eq!(client.query_batch(&items).expect("batch"), verdicts);
    assert_eq!(server.request_count(), 1);

    // > 50 hashes rejected locally.
    let too_many: Vec<_> = (0..=MAX_BATCH_SIZE)
        .map(|i| {
            let byte = u8::try_from(i).expect("small");
            (Sha256Hex::from_digest(&[byte; 32]), CloudFileType::Pe)
        })
        .collect();
    assert_eq!(
        client.query_batch(&too_many),
        Err(CloudError::BatchTooLarge {
            requested: MAX_BATCH_SIZE + 1,
            max: MAX_BATCH_SIZE
        })
    );
    assert_eq!(server.request_count(), 1);
}

#[test]
fn killswitch_whitelist_wins_and_byok_keys_stay_with_their_provider() {
    let mut table = HashMap::new();
    table.insert("a".repeat(64), "whitelisted");
    let edge = MockHttpServer::start(edge_handler(table)).expect("edge mock");
    let byok = MockHttpServer::start(|req: &RecordedRequest| {
        if req.path.starts_with("/api/v1") {
            MockResponse::json(
                200,
                r#"{"query_status":"ok","data":[{"signature":"AgentTesla"}]}"#,
            )
        } else {
            MockResponse::json(
                200,
                r#"{"data":{"attributes":{"last_analysis_stats":{"malicious":12}}}}"#,
            )
        }
    })
    .expect("byok mock");

    let mut config = online_config(&edge.base_url());
    config.cloud_byok = CloudByokConfig {
        malwarebazaar_api_key: Some(ApiKey::new("MB-SECRET-1").expect("key")),
        virustotal_api_key: None,
    };
    let options = CloudClientOptions {
        malwarebazaar_endpoint: format!("{}/api/v1/", byok.base_url()),
        virustotal_endpoint: format!("{}/api/v3/files", byok.base_url()),
        ..fast_options()
    };
    let client = CloudReputationClient::new(&config, options).expect("client");

    // Kill-Switch whitelist from the edge wins; BYOK providers are not even consulted.
    assert_eq!(
        client.query(&hash_of('a'), CloudFileType::Pe),
        CloudVerdict::Whitelisted
    );
    assert_eq!(byok.request_count(), 0);

    // Unknown at the edge ??MalwareBazaar BYOK lookup.
    let verdict = client.query(&hash_of('b'), CloudFileType::Pe);
    assert!(matches!(
        verdict,
        CloudVerdict::Malicious { ref threat_name, provider: CloudProvider::MalwareBazaar, .. }
            if threat_name == "MalwareBazaar.AgentTesla"
    ));
    let mb_requests = byok.requests();
    assert_eq!(mb_requests.len(), 1);
    assert_eq!(mb_requests[0].header("auth-key"), Some("MB-SECRET-1"));
    assert_eq!(
        mb_requests[0].body_text(),
        format!("query=get_info&hash={}", "b".repeat(64))
    );
    // The key never reaches the Studio0808 edge.
    for req in edge.requests() {
        assert!(!format!("{:?}", req.headers).contains("MB-SECRET-1"));
        assert!(!req.body_text().contains("MB-SECRET-1"));
    }

    // Switch to a VirusTotal-only BYOK setup with a 1 request/minute local quota.
    config.cloud_byok = CloudByokConfig {
        malwarebazaar_api_key: None,
        virustotal_api_key: Some(ApiKey::new("VT-SECRET-2").expect("key")),
    };
    let options = CloudClientOptions {
        malwarebazaar_endpoint: format!("{}/api/v1/", byok.base_url()),
        virustotal_endpoint: format!("{}/api/v3/files", byok.base_url()),
        virustotal_requests_per_minute: 1,
        ..fast_options()
    };
    let client = CloudReputationClient::new(&config, options).expect("client");
    let verdict = client.query(&hash_of('c'), CloudFileType::Pe);
    assert!(matches!(
        verdict,
        CloudVerdict::Malicious {
            provider: CloudProvider::VirusTotal,
            severity: ThreatSeverity::High,
            ..
        }
    ));
    let vt_req = byok.requests().pop().expect("vt request");
    assert_eq!(vt_req.method, "GET");
    assert_eq!(vt_req.path, format!("/api/v3/files/{}", "c".repeat(64)));
    assert_eq!(vt_req.header("x-apikey"), Some("VT-SECRET-2"));

    // Local quota exhausted ??no request, degraded (not cached).
    let before = byok.request_count();
    assert_eq!(
        client.query(&hash_of('d'), CloudFileType::Pe),
        CloudVerdict::Unavailable(UnavailableReason::RateLimited)
    );
    assert_eq!(byok.request_count(), before);
}
