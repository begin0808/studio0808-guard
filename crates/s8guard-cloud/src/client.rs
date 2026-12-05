// SPDX-License-Identifier: MPL-2.0

//! Thread-safe cloud reputation client.
//!
//! Query pipeline for one hash (`query`):
//! 1. **Hard offline gate** (first statement): `offline_mode == true` returns
//!    [`CloudVerdict::OfflineSkipped`] before touching cache, DNS or sockets.
//! 2. LRU + TTL cache (default 10,000 entries / 6 h).
//! 3. In-flight de-duplication: concurrent scans of the same hash share one request.
//! 4. Provider chain under ONE overall time budget (default 1500 ms):
//!    Studio0808 edge Worker → MalwareBazaar (BYOK) → VirusTotal (BYOK).
//!    The Kill-Switch whitelist from the edge always wins and stops the chain.
//! 5. Graceful degradation: timeouts, DNS/connection failures, 5xx, 429 and 401/403
//!    yield [`CloudVerdict::Unavailable`] and open a per-provider circuit breaker so a
//!    dead network costs at most one timeout per cooldown window, never one per file.

use std::collections::{HashMap, HashSet, VecDeque};
use std::io::Read;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, RwLock};
use std::time::{Duration, Instant};

use reqwest::blocking::{Client, RequestBuilder};
use reqwest::header::{HeaderValue, ACCEPT, CONTENT_TYPE};
use reqwest::redirect::Policy as RedirectPolicy;
use reqwest::Url;
use s8guard_types::{ApiKey, AppConfig};
use tracing::{debug, warn};

use crate::cache::LruTtlCache;
use crate::error::CloudError;
use crate::hash::{CloudFileType, Sha256Hex};
use crate::providers::{
    build_edge_batch_body, build_malwarebazaar_body, parse_edge_batch_response,
    parse_malwarebazaar_response, parse_virustotal_response, DEFAULT_VT_MALICIOUS_THRESHOLD,
};
use crate::verdict::{CloudProvider, CloudVerdict, UnavailableReason};

/// Maximum hashes per batch query (matches the edge Worker limit).
pub const MAX_BATCH_SIZE: usize = 50;
/// Default overall time budget for one query (all providers combined).
pub const DEFAULT_REQUEST_TIMEOUT: Duration = Duration::from_millis(1500);
/// Default LRU cache capacity.
pub const DEFAULT_CACHE_CAPACITY: usize = 10_000;
/// Default TTL for `Unknown` and `Whitelisted` cache entries.
pub const DEFAULT_CACHE_TTL: Duration = Duration::from_secs(6 * 3600);
/// Default TTL for `Malicious` / `Suspicious` entries, kept short so a global
/// Kill-Switch false-positive fix reaches clients within minutes.
pub const DEFAULT_HIT_CACHE_TTL: Duration = Duration::from_secs(5 * 60);
/// Default circuit-breaker cooldown after a provider failure.
pub const DEFAULT_FAILURE_COOLDOWN: Duration = Duration::from_secs(30);
/// Default abuse.ch MalwareBazaar API endpoint.
pub const DEFAULT_MALWAREBAZAAR_ENDPOINT: &str = "https://mb-api.abuse.ch/api/v1/";
/// Default VirusTotal v3 file lookup endpoint (`/{sha256}` is appended).
pub const DEFAULT_VIRUSTOTAL_ENDPOINT: &str = "https://www.virustotal.com/api/v3/files";
/// Default VirusTotal public API quota (requests per minute).
pub const DEFAULT_VT_REQUESTS_PER_MINUTE: u32 = 4;
/// Fixed, anonymous User-Agent (no host, user, OS or hardware identifiers).
pub const USER_AGENT: &str = concat!("s8guard-cloud/", env!("CARGO_PKG_VERSION"));

const MAX_EDGE_RESPONSE_BYTES: u64 = 64 * 1024;
const MAX_MALWAREBAZAAR_RESPONSE_BYTES: u64 = 1024 * 1024;
const MAX_VIRUSTOTAL_RESPONSE_BYTES: u64 = 4 * 1024 * 1024;
const MIN_REQUEST_BUDGET: Duration = Duration::from_millis(50);
/// Reserved for response hand-off and parsing so the whole query (not just the socket
/// wait) completes within `request_timeout`.
const DEADLINE_SAFETY_MARGIN: Duration = Duration::from_millis(100);
const FOLLOWER_WAIT_SLACK: Duration = Duration::from_millis(250);
const VT_WINDOW: Duration = Duration::from_secs(60);

/// Tunable client options (production defaults via [`Default`]).
#[derive(Debug, Clone)]
pub struct CloudClientOptions {
    /// Overall time budget for one query across all providers (default 1500 ms).
    pub request_timeout: Duration,
    /// Maximum cached hashes (default 10,000; `0` disables the cache).
    pub cache_capacity: usize,
    /// TTL for `Unknown` / `Whitelisted` results (default 6 h).
    pub cache_ttl: Duration,
    /// TTL for `Malicious` / `Suspicious` results (default 5 min).
    pub hit_cache_ttl: Duration,
    /// Circuit-breaker cooldown after a provider failure (default 30 s).
    pub failure_cooldown: Duration,
    /// MalwareBazaar endpoint (overridable for tests).
    pub malwarebazaar_endpoint: String,
    /// VirusTotal v3 files endpoint (overridable for tests).
    pub virustotal_endpoint: String,
    /// Local VirusTotal request quota per rolling minute (default 4, `0` disables VT).
    pub virustotal_requests_per_minute: u32,
    /// Engines required for a VirusTotal `Malicious` verdict (default 5).
    pub virustotal_malicious_threshold: u32,
}

impl Default for CloudClientOptions {
    fn default() -> Self {
        Self {
            request_timeout: DEFAULT_REQUEST_TIMEOUT,
            cache_capacity: DEFAULT_CACHE_CAPACITY,
            cache_ttl: DEFAULT_CACHE_TTL,
            hit_cache_ttl: DEFAULT_HIT_CACHE_TTL,
            failure_cooldown: DEFAULT_FAILURE_COOLDOWN,
            malwarebazaar_endpoint: DEFAULT_MALWAREBAZAAR_ENDPOINT.to_string(),
            virustotal_endpoint: DEFAULT_VIRUSTOTAL_ENDPOINT.to_string(),
            virustotal_requests_per_minute: DEFAULT_VT_REQUESTS_PER_MINUTE,
            virustotal_malicious_threshold: DEFAULT_VT_MALICIOUS_THRESHOLD,
        }
    }
}

/// Counters for observability and tests.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct CloudClientStats {
    /// HTTP requests actually handed to the network stack.
    pub network_requests: u64,
    /// Queries answered from the LRU cache.
    pub cache_hits: u64,
    /// Queries short-circuited by `offline_mode`.
    pub offline_skips: u64,
    /// Query parameters rejected locally by the Zero-PII validator.
    pub rejected_inputs: u64,
}

#[derive(Default)]
struct Counters {
    network_requests: AtomicU64,
    cache_hits: AtomicU64,
    offline_skips: AtomicU64,
    rejected_inputs: AtomicU64,
}

#[derive(Clone, PartialEq, Eq)]
struct Settings {
    edge_batch_url: Option<Url>,
    malwarebazaar_key: Option<ApiKey>,
    virustotal_key: Option<ApiKey>,
}

#[derive(Default)]
struct Breakers {
    edge: Mutex<Option<Instant>>,
    malwarebazaar: Mutex<Option<Instant>>,
    virustotal: Mutex<Option<Instant>>,
}

impl Breakers {
    fn slot(&self, provider: CloudProvider) -> &Mutex<Option<Instant>> {
        match provider {
            CloudProvider::Studio0808Edge => &self.edge,
            CloudProvider::MalwareBazaar => &self.malwarebazaar,
            CloudProvider::VirusTotal => &self.virustotal,
        }
    }

    fn is_open(&self, provider: CloudProvider, now: Instant) -> bool {
        self.slot(provider)
            .lock()
            .map(|guard| guard.is_some_and(|until| now < until))
            .unwrap_or(false)
    }

    fn trip(&self, provider: CloudProvider, cooldown: Duration) {
        if let Ok(mut guard) = self.slot(provider).lock() {
            *guard = Instant::now().checked_add(cooldown);
        }
    }

    fn reset(&self) {
        for provider in [
            CloudProvider::Studio0808Edge,
            CloudProvider::MalwareBazaar,
            CloudProvider::VirusTotal,
        ] {
            if let Ok(mut guard) = self.slot(provider).lock() {
                *guard = None;
            }
        }
    }
}

struct InFlight {
    result: Mutex<Option<CloudVerdict>>,
    ready: Condvar,
}

impl InFlight {
    fn new() -> Self {
        Self {
            result: Mutex::new(None),
            ready: Condvar::new(),
        }
    }

    fn publish(&self, verdict: CloudVerdict) {
        if let Ok(mut guard) = self.result.lock() {
            if guard.is_none() {
                *guard = Some(verdict);
            }
        }
        self.ready.notify_all();
    }

    fn wait(&self, timeout: Duration) -> Option<CloudVerdict> {
        let deadline = Instant::now().checked_add(timeout)?;
        let mut guard = self.result.lock().ok()?;
        loop {
            if let Some(verdict) = guard.as_ref() {
                return Some(verdict.clone());
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return None;
            }
            let (next, _) = self.ready.wait_timeout(guard, remaining).ok()?;
            guard = next;
        }
    }
}

/// Removes the in-flight entry (and wakes followers) even on early return.
struct FlightGuard<'a> {
    client: &'a CloudReputationClient,
    hash: Sha256Hex,
    flight: Arc<InFlight>,
}

impl Drop for FlightGuard<'_> {
    fn drop(&mut self) {
        self.flight.publish(CloudVerdict::Unavailable(
            UnavailableReason::InvalidResponse,
        ));
        if let Ok(mut map) = self.client.inflight.lock() {
            map.remove(&self.hash);
        }
    }
}

enum Transport {
    Response { status: u16, body: Vec<u8> },
    Failed(UnavailableReason),
}

struct Pending {
    hash: Sha256Hex,
    file_type: CloudFileType,
    hit: Option<CloudVerdict>,
    degraded: Option<UnavailableReason>,
}

/// Privacy-preserving, thread-safe SHA-256 cloud reputation client.
pub struct CloudReputationClient {
    offline: AtomicBool,
    settings: RwLock<Settings>,
    options: CloudClientOptions,
    malwarebazaar_url: Url,
    virustotal_base: String,
    http: Mutex<Option<Client>>,
    cache: Mutex<LruTtlCache<Sha256Hex, CloudVerdict>>,
    inflight: Mutex<HashMap<Sha256Hex, Arc<InFlight>>>,
    breakers: Breakers,
    vt_window: Mutex<VecDeque<Instant>>,
    counters: Counters,
}

impl CloudReputationClient {
    /// Creates a client from the active [`AppConfig`] and tuning options.
    ///
    /// No network activity happens here; the HTTP client is built lazily on the first
    /// online query. An invalid edge endpoint disables only the edge provider.
    pub fn new(config: &AppConfig, options: CloudClientOptions) -> Result<Self, CloudError> {
        if options.request_timeout < MIN_REQUEST_BUDGET
            || options.request_timeout > Duration::from_secs(30)
        {
            return Err(CloudError::InvalidOption(
                "request_timeout must be between 50 ms and 30 s".to_string(),
            ));
        }
        let malwarebazaar_url = parse_endpoint(&options.malwarebazaar_endpoint)?;
        let virustotal_base = parse_endpoint(&options.virustotal_endpoint)?
            .as_str()
            .trim_end_matches('/')
            .to_string();

        let client = Self {
            offline: AtomicBool::new(config.offline_mode),
            settings: RwLock::new(settings_from_config_lenient(config)),
            cache: Mutex::new(LruTtlCache::new(options.cache_capacity)),
            options,
            malwarebazaar_url,
            virustotal_base,
            http: Mutex::new(None),
            inflight: Mutex::new(HashMap::new()),
            breakers: Breakers::default(),
            vt_window: Mutex::new(VecDeque::new()),
            counters: Counters::default(),
        };
        Ok(client)
    }

    /// Validates the cloud-related parts of a configuration (edge endpoint URL) with
    /// stricter URL parsing than `AppConfig::validate`. Offline configs always pass.
    pub fn validate_config(config: &AppConfig) -> Result<(), CloudError> {
        if config.offline_mode {
            return Ok(());
        }
        edge_batch_url(&config.cloud_endpoint_url).map(|_| ())
    }

    /// Hot-applies a new configuration (offline switch, endpoint, BYOK keys).
    ///
    /// Switching `offline_mode` on takes effect immediately for all new queries.
    /// Changing the endpoint or keys clears the cache and resets circuit breakers.
    pub fn apply_config(&self, config: &AppConfig) {
        self.offline.store(config.offline_mode, Ordering::Release);
        let next = settings_from_config_lenient(config);
        let changed = match self.settings.write() {
            Ok(mut guard) => {
                let changed = *guard != next;
                *guard = next;
                changed
            }
            Err(_) => false,
        };
        if changed {
            self.clear_cache();
            self.breakers.reset();
            debug!("cloud reputation providers reconfigured; cache cleared");
        }
    }

    /// Returns `true` while `offline_mode` is enabled.
    #[must_use]
    pub fn is_offline(&self) -> bool {
        self.offline.load(Ordering::Acquire)
    }

    /// Drops every cached verdict.
    pub fn clear_cache(&self) {
        if let Ok(mut cache) = self.cache.lock() {
            cache.clear();
        }
    }

    /// Returns a snapshot of the client counters.
    #[must_use]
    pub fn stats(&self) -> CloudClientStats {
        CloudClientStats {
            network_requests: self.counters.network_requests.load(Ordering::Acquire),
            cache_hits: self.counters.cache_hits.load(Ordering::Acquire),
            offline_skips: self.counters.offline_skips.load(Ordering::Acquire),
            rejected_inputs: self.counters.rejected_inputs.load(Ordering::Acquire),
        }
    }

    /// String-based entry point: offline gate first, then strict Zero-PII validation
    /// (`^[0-9a-f]{64}$` and a known type code) before anything else.
    pub fn query_str(
        &self,
        sha256_hex: &str,
        file_type_code: &str,
    ) -> Result<CloudVerdict, CloudError> {
        if self.is_offline() {
            self.counters.offline_skips.fetch_add(1, Ordering::AcqRel);
            return Ok(CloudVerdict::OfflineSkipped);
        }
        let validated = Sha256Hex::parse(sha256_hex)
            .and_then(|hash| CloudFileType::from_code(file_type_code).map(|ft| (hash, ft)));
        match validated {
            Ok((hash, file_type)) => Ok(self.query(&hash, file_type)),
            Err(err) => {
                self.counters.rejected_inputs.fetch_add(1, Ordering::AcqRel);
                Err(err)
            }
        }
    }

    /// Looks up one validated hash. Never fails: network problems degrade to
    /// [`CloudVerdict::Unavailable`].
    pub fn query(&self, hash: &Sha256Hex, file_type: CloudFileType) -> CloudVerdict {
        if self.is_offline() {
            self.counters.offline_skips.fetch_add(1, Ordering::AcqRel);
            return CloudVerdict::OfflineSkipped;
        }
        if let Some(hit) = self.cache_get(hash) {
            return hit;
        }

        let Some((flight, is_leader)) = self.join_flight(hash) else {
            return CloudVerdict::Unavailable(UnavailableReason::ClientInit);
        };
        if !is_leader {
            return flight
                .wait(
                    self.options
                        .request_timeout
                        .saturating_add(FOLLOWER_WAIT_SLACK),
                )
                .unwrap_or(CloudVerdict::Unavailable(UnavailableReason::Timeout));
        }

        let guard = FlightGuard {
            client: self,
            hash: hash.clone(),
            flight,
        };
        // Another leader may have finished between our cache miss and joining.
        let verdict = match self.cache_get(hash) {
            Some(hit) => hit,
            None => {
                let deadline = self.deadline();
                self.resolve(&[(hash.clone(), file_type)], deadline)
                    .pop()
                    .unwrap_or(CloudVerdict::Unavailable(
                        UnavailableReason::InvalidResponse,
                    ))
            }
        };
        guard.flight.publish(verdict.clone());
        drop(guard);
        verdict
    }

    /// Looks up to [`MAX_BATCH_SIZE`] validated hashes with one edge request.
    ///
    /// Returns one verdict per input item, in order. Cached hashes are not re-sent and
    /// duplicate hashes are sent once.
    pub fn query_batch(
        &self,
        items: &[(Sha256Hex, CloudFileType)],
    ) -> Result<Vec<CloudVerdict>, CloudError> {
        if self.is_offline() {
            self.counters
                .offline_skips
                .fetch_add(items.len() as u64, Ordering::AcqRel);
            return Ok(vec![CloudVerdict::OfflineSkipped; items.len()]);
        }
        if items.len() > MAX_BATCH_SIZE {
            return Err(CloudError::BatchTooLarge {
                requested: items.len(),
                max: MAX_BATCH_SIZE,
            });
        }

        let mut answers: HashMap<Sha256Hex, CloudVerdict> = HashMap::new();
        let mut misses: Vec<(Sha256Hex, CloudFileType)> = Vec::new();
        let mut seen: HashSet<&Sha256Hex> = HashSet::new();
        for (hash, file_type) in items {
            if !seen.insert(hash) {
                continue;
            }
            match self.cache_get(hash) {
                Some(hit) => {
                    answers.insert(hash.clone(), hit);
                }
                None => misses.push((hash.clone(), *file_type)),
            }
        }

        if !misses.is_empty() {
            let resolved = self.resolve(&misses, self.deadline());
            for ((hash, _), verdict) in misses.into_iter().zip(resolved) {
                answers.insert(hash, verdict);
            }
        }

        Ok(items
            .iter()
            .map(|(hash, _)| answers.get(hash).cloned().unwrap_or(CloudVerdict::Unknown))
            .collect())
    }

    // ---------------------------------------------------------------------
    // Internals
    // ---------------------------------------------------------------------

    fn deadline(&self) -> Instant {
        let now = Instant::now();
        now.checked_add(self.options.request_timeout).unwrap_or(now)
    }

    fn cache_get(&self, hash: &Sha256Hex) -> Option<CloudVerdict> {
        let hit = self
            .cache
            .lock()
            .ok()
            .and_then(|mut cache| cache.get(hash, Instant::now()));
        if hit.is_some() {
            self.counters.cache_hits.fetch_add(1, Ordering::AcqRel);
        }
        hit
    }

    fn cache_put(&self, hash: &Sha256Hex, verdict: &CloudVerdict) {
        let ttl = match verdict {
            CloudVerdict::Unknown | CloudVerdict::Whitelisted => self.options.cache_ttl,
            CloudVerdict::Malicious { .. } | CloudVerdict::Suspicious { .. } => {
                self.options.hit_cache_ttl
            }
            CloudVerdict::OfflineSkipped | CloudVerdict::Unavailable(_) => return,
        };
        if let Ok(mut cache) = self.cache.lock() {
            cache.insert(hash.clone(), verdict.clone(), ttl, Instant::now());
        }
    }

    fn join_flight(&self, hash: &Sha256Hex) -> Option<(Arc<InFlight>, bool)> {
        let mut map = self.inflight.lock().ok()?;
        if let Some(existing) = map.get(hash) {
            return Some((Arc::clone(existing), false));
        }
        let flight = Arc::new(InFlight::new());
        map.insert(hash.clone(), Arc::clone(&flight));
        Some((flight, true))
    }

    fn settings_snapshot(&self) -> Option<Settings> {
        self.settings.read().ok().map(|guard| guard.clone())
    }

    /// Runs the provider chain for cache misses and caches definitive answers.
    fn resolve(
        &self,
        items: &[(Sha256Hex, CloudFileType)],
        deadline: Instant,
    ) -> Vec<CloudVerdict> {
        let Some(settings) = self.settings_snapshot() else {
            return vec![CloudVerdict::Unavailable(UnavailableReason::ClientInit); items.len()];
        };

        let mut pending: Vec<Pending> = items
            .iter()
            .map(|(hash, file_type)| Pending {
                hash: hash.clone(),
                file_type: *file_type,
                hit: None,
                degraded: None,
            })
            .collect();

        // 1. Studio0808 edge Worker (Kill-Switch whitelist + malicious IOCs).
        if let Some(url) = &settings.edge_batch_url {
            self.query_edge(url, &mut pending, deadline);
        }

        // 2./3. Optional BYOK providers for hashes the edge did not resolve.
        for item in &mut pending {
            if item.hit.is_some() {
                continue;
            }
            if let Some(key) = &settings.malwarebazaar_key {
                match self.query_malwarebazaar(key, &item.hash, deadline) {
                    CloudVerdict::Unavailable(reason) => item.degraded = Some(reason),
                    verdict if verdict.is_definitive_hit() => {
                        item.hit = Some(verdict);
                        continue;
                    }
                    _ => {}
                }
            }
            if let Some(key) = &settings.virustotal_key {
                match self.query_virustotal(key, &item.hash, deadline) {
                    CloudVerdict::Unavailable(reason) => item.degraded = Some(reason),
                    verdict if verdict.is_definitive_hit() => item.hit = Some(verdict),
                    _ => {}
                }
            }
        }

        // offline_mode may have been switched on while requests were in flight.
        if self.is_offline() {
            return vec![CloudVerdict::OfflineSkipped; pending.len()];
        }

        pending
            .into_iter()
            .map(|item| {
                let verdict = match (item.hit, item.degraded) {
                    (Some(hit), _) => hit,
                    (None, Some(reason)) => CloudVerdict::Unavailable(reason),
                    (None, None) => CloudVerdict::Unknown,
                };
                self.cache_put(&item.hash, &verdict);
                verdict
            })
            .collect()
    }

    fn query_edge(&self, url: &Url, pending: &mut [Pending], deadline: Instant) {
        let items: Vec<(Sha256Hex, CloudFileType)> = pending
            .iter()
            .map(|p| (p.hash.clone(), p.file_type))
            .collect();
        let body = match build_edge_batch_body(&items) {
            Ok(body) => body,
            Err(err) => {
                warn!(error = %err, "failed to encode cloud batch request");
                for item in pending.iter_mut() {
                    item.degraded = Some(UnavailableReason::InvalidResponse);
                }
                return;
            }
        };

        let transport = self.send(
            CloudProvider::Studio0808Edge,
            deadline,
            MAX_EDGE_RESPONSE_BYTES,
            |client| {
                client
                    .post(url.clone())
                    .header(CONTENT_TYPE, "application/json")
                    .header(ACCEPT, "application/json")
                    .body(body)
            },
        );

        match transport {
            Transport::Response { status: 200, body } => {
                let requested: Vec<Sha256Hex> = items.into_iter().map(|(h, _)| h).collect();
                let parsed = parse_edge_batch_response(&body, &requested);
                for item in pending.iter_mut() {
                    match parsed.get(&item.hash) {
                        Some(CloudVerdict::Unavailable(reason)) => item.degraded = Some(*reason),
                        Some(verdict) if verdict.is_definitive_hit() => {
                            item.hit = Some(verdict.clone());
                        }
                        _ => {}
                    }
                }
            }
            Transport::Response { status, .. } => {
                debug!(status, "cloud edge returned unexpected status");
                for item in pending.iter_mut() {
                    item.degraded = Some(UnavailableReason::InvalidResponse);
                }
            }
            Transport::Failed(reason) => {
                for item in pending.iter_mut() {
                    item.degraded = Some(reason);
                }
            }
        }
    }

    fn query_malwarebazaar(
        &self,
        key: &ApiKey,
        hash: &Sha256Hex,
        deadline: Instant,
    ) -> CloudVerdict {
        let Some(auth) = sensitive_header(key) else {
            return CloudVerdict::Unavailable(UnavailableReason::ClientInit);
        };
        let body = build_malwarebazaar_body(hash);
        let url = self.malwarebazaar_url.clone();
        let transport = self.send(
            CloudProvider::MalwareBazaar,
            deadline,
            MAX_MALWAREBAZAAR_RESPONSE_BYTES,
            |client| {
                client
                    .post(url)
                    .header(CONTENT_TYPE, "application/x-www-form-urlencoded")
                    .header(ACCEPT, "application/json")
                    .header("Auth-Key", auth)
                    .body(body)
            },
        );
        match transport {
            Transport::Response { status: 200, body } => {
                let verdict = parse_malwarebazaar_response(&body);
                if verdict == CloudVerdict::Unavailable(UnavailableReason::Unauthorized) {
                    self.breakers
                        .trip(CloudProvider::MalwareBazaar, self.options.failure_cooldown);
                }
                verdict
            }
            Transport::Response { .. } => {
                CloudVerdict::Unavailable(UnavailableReason::InvalidResponse)
            }
            Transport::Failed(reason) => CloudVerdict::Unavailable(reason),
        }
    }

    fn query_virustotal(&self, key: &ApiKey, hash: &Sha256Hex, deadline: Instant) -> CloudVerdict {
        if self.options.virustotal_requests_per_minute == 0 {
            return CloudVerdict::Unknown;
        }
        if self
            .breakers
            .is_open(CloudProvider::VirusTotal, Instant::now())
        {
            return CloudVerdict::Unavailable(UnavailableReason::CircuitOpen);
        }
        if !self.vt_acquire_slot() {
            return CloudVerdict::Unavailable(UnavailableReason::RateLimited);
        }
        let Some(auth) = sensitive_header(key) else {
            return CloudVerdict::Unavailable(UnavailableReason::ClientInit);
        };
        let url = format!("{}/{}", self.virustotal_base, hash.as_str());
        let transport = self.send(
            CloudProvider::VirusTotal,
            deadline,
            MAX_VIRUSTOTAL_RESPONSE_BYTES,
            |client| {
                client
                    .get(url)
                    .header(ACCEPT, "application/json")
                    .header("x-apikey", auth)
            },
        );
        match transport {
            Transport::Response { status: 200, body } => {
                parse_virustotal_response(&body, self.options.virustotal_malicious_threshold)
            }
            Transport::Response { status: 404, .. } => CloudVerdict::Unknown,
            Transport::Response { .. } => {
                CloudVerdict::Unavailable(UnavailableReason::InvalidResponse)
            }
            Transport::Failed(reason) => CloudVerdict::Unavailable(reason),
        }
    }

    fn vt_acquire_slot(&self) -> bool {
        let Ok(mut window) = self.vt_window.lock() else {
            return false;
        };
        let now = Instant::now();
        while window
            .front()
            .is_some_and(|t| now.saturating_duration_since(*t) >= VT_WINDOW)
        {
            window.pop_front();
        }
        let limit = usize::try_from(self.options.virustotal_requests_per_minute).unwrap_or(0);
        if window.len() >= limit {
            return false;
        }
        window.push_back(now);
        true
    }

    fn http_client(&self) -> Option<Client> {
        let mut guard = self.http.lock().ok()?;
        if let Some(client) = guard.as_ref() {
            return Some(client.clone());
        }
        match build_http_client(self.options.request_timeout) {
            Ok(client) => {
                *guard = Some(client.clone());
                Some(client)
            }
            Err(err) => {
                warn!(error = %err, "failed to initialise cloud reputation HTTP client");
                None
            }
        }
    }

    /// Sends one request within the remaining budget. Second offline gate: re-checked
    /// immediately before the request is handed to the network stack.
    fn send<F>(
        &self,
        provider: CloudProvider,
        deadline: Instant,
        max_body_bytes: u64,
        build: F,
    ) -> Transport
    where
        F: FnOnce(&Client) -> RequestBuilder,
    {
        if self.is_offline() {
            return Transport::Failed(UnavailableReason::CircuitOpen);
        }
        if self.breakers.is_open(provider, Instant::now()) {
            return Transport::Failed(UnavailableReason::CircuitOpen);
        }
        // Build (or reuse) the client BEFORE measuring the remaining budget so the
        // one-time lazy initialisation cost is charged against the query deadline.
        let Some(client) = self.http_client() else {
            return Transport::Failed(UnavailableReason::ClientInit);
        };
        let remaining = deadline
            .saturating_duration_since(Instant::now())
            .saturating_sub(DEADLINE_SAFETY_MARGIN);
        if remaining < MIN_REQUEST_BUDGET {
            return Transport::Failed(UnavailableReason::Timeout);
        }

        self.counters
            .network_requests
            .fetch_add(1, Ordering::AcqRel);
        let response = match build(&client).timeout(remaining).send() {
            Ok(response) => response,
            Err(err) => {
                let reason = if err.is_timeout() {
                    UnavailableReason::Timeout
                } else {
                    UnavailableReason::Network
                };
                debug!(%provider, ?reason, "cloud provider request failed");
                self.breakers.trip(provider, self.options.failure_cooldown);
                return Transport::Failed(reason);
            }
        };

        let status = response.status().as_u16();
        let failure = match status {
            500..=599 => Some(UnavailableReason::ServerError(status)),
            429 => Some(UnavailableReason::RateLimited),
            401 | 403 => Some(UnavailableReason::Unauthorized),
            _ => None,
        };
        if let Some(reason) = failure {
            debug!(%provider, status, "cloud provider degraded");
            self.breakers.trip(provider, self.options.failure_cooldown);
            return Transport::Failed(reason);
        }
        if response
            .content_length()
            .is_some_and(|len| len > max_body_bytes)
        {
            return Transport::Failed(UnavailableReason::InvalidResponse);
        }

        let mut body = Vec::new();
        let mut limited = response.take(max_body_bytes.saturating_add(1));
        if let Err(err) = limited.read_to_end(&mut body) {
            let reason = if err.kind() == std::io::ErrorKind::TimedOut {
                UnavailableReason::Timeout
            } else {
                UnavailableReason::Network
            };
            self.breakers.trip(provider, self.options.failure_cooldown);
            return Transport::Failed(reason);
        }
        if body.len() as u64 > max_body_bytes {
            return Transport::Failed(UnavailableReason::InvalidResponse);
        }
        Transport::Response { status, body }
    }
}

fn sensitive_header(key: &ApiKey) -> Option<HeaderValue> {
    let mut value = HeaderValue::from_str(key.expose_secret()).ok()?;
    value.set_sensitive(true);
    Some(value)
}

fn build_http_client(timeout: Duration) -> Result<Client, reqwest::Error> {
    // SECURITY: rustls certificate verification stays enabled; no redirects (a hash
    // must never be forwarded to a host we did not choose); no cookies; fixed UA.
    Client::builder()
        .user_agent(USER_AGENT)
        .connect_timeout(timeout)
        .timeout(timeout)
        .redirect(RedirectPolicy::none())
        .referer(false)
        .pool_max_idle_per_host(4)
        .build()
}

/// Accepts `https://` URLs, or plain `http://` only for exact loopback hosts
/// (`127.0.0.1`, `localhost`, `[::1]`) used by local tests. Credentials, query
/// strings and fragments are rejected.
fn parse_endpoint(raw: &str) -> Result<Url, CloudError> {
    let url = Url::parse(raw.trim())
        .map_err(|err| CloudError::InvalidOption(format!("invalid endpoint URL: {err}")))?;
    let loopback = matches!(
        url.host_str(),
        Some("127.0.0.1" | "localhost" | "[::1]" | "::1")
    );
    match url.scheme() {
        "https" => {}
        "http" if loopback => {}
        _ => {
            return Err(CloudError::InvalidOption(
                "endpoint must use https:// (plain http:// only for loopback)".to_string(),
            ));
        }
    }
    if url.host_str().is_none_or(str::is_empty) {
        return Err(CloudError::InvalidOption(
            "endpoint URL has no host".to_string(),
        ));
    }
    if !url.username().is_empty() || url.password().is_some() {
        return Err(CloudError::InvalidOption(
            "endpoint URL must not embed credentials".to_string(),
        ));
    }
    if url.query().is_some() || url.fragment().is_some() {
        return Err(CloudError::InvalidOption(
            "endpoint URL must not contain a query string or fragment".to_string(),
        ));
    }
    Ok(url)
}

/// Derives `{cloud_endpoint_url}/batch` (e.g. `https://host/guard/v1/reputation/batch`).
fn edge_batch_url(endpoint: &str) -> Result<Url, CloudError> {
    let base = parse_endpoint(endpoint)?;
    let joined = format!("{}/batch", base.as_str().trim_end_matches('/'));
    Url::parse(&joined)
        .map_err(|err| CloudError::InvalidOption(format!("invalid batch endpoint URL: {err}")))
}

fn settings_from_config_lenient(config: &AppConfig) -> Settings {
    let edge_batch_url = if config.cloud_endpoint_url.trim().is_empty() {
        None
    } else {
        match edge_batch_url(&config.cloud_endpoint_url) {
            Ok(url) => Some(url),
            Err(err) => {
                if !config.offline_mode {
                    warn!(error = %err, "cloud edge endpoint disabled");
                }
                None
            }
        }
    };
    Settings {
        edge_batch_url,
        malwarebazaar_key: config
            .cloud_byok
            .malwarebazaar_api_key
            .clone()
            .filter(|k| !k.is_redacted_marker()),
        virustotal_key: config
            .cloud_byok
            .virustotal_api_key
            .clone()
            .filter(|k| !k.is_redacted_marker()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn endpoint_validation() {
        assert!(parse_endpoint("https://api.studio0808.dev/guard/v1/reputation").is_ok());
        assert!(parse_endpoint("http://127.0.0.1:8080/v1/reputation").is_ok());
        assert!(parse_endpoint("http://localhost:1/x").is_ok());
        assert!(parse_endpoint("http://localhost.evil.example/x").is_err());
        assert!(parse_endpoint("http://example.com/x").is_err());
        assert!(parse_endpoint("https://user:pw@example.com/x").is_err());
        assert!(parse_endpoint("https://example.com/x?id=1").is_err());
        assert!(parse_endpoint("ftp://example.com").is_err());
        let batch =
            edge_batch_url("https://api.studio0808.dev/guard/v1/reputation/").expect("batch url");
        assert_eq!(
            batch.as_str(),
            "https://api.studio0808.dev/guard/v1/reputation/batch"
        );
    }

    #[test]
    fn invalid_timeout_option_rejected() {
        let opts = CloudClientOptions {
            request_timeout: Duration::from_millis(1),
            ..CloudClientOptions::default()
        };
        assert!(CloudReputationClient::new(&AppConfig::default(), opts).is_err());
    }
}
