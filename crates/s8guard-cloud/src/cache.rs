// SPDX-License-Identifier: MPL-2.0

//! Bounded LRU cache with per-entry TTL (not internally synchronised; the client
//! wraps it in a `Mutex`).
//!
//! Recency is tracked with a monotonically increasing tick stored in a `BTreeMap`,
//! giving `O(log n)` get/insert/evict without any `unsafe` linked-list code.

use std::collections::{BTreeMap, HashMap};
use std::hash::Hash;
use std::time::{Duration, Instant};

struct Slot<V> {
    value: V,
    expires_at: Instant,
    tick: u64,
}

/// Bounded least-recently-used cache whose entries also expire after a TTL.
pub struct LruTtlCache<K, V> {
    capacity: usize,
    map: HashMap<K, Slot<V>>,
    order: BTreeMap<u64, K>,
    next_tick: u64,
}

impl<K: Hash + Eq + Clone, V: Clone> LruTtlCache<K, V> {
    /// Creates a cache holding at most `capacity` entries (`0` disables caching).
    #[must_use]
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            map: HashMap::new(),
            order: BTreeMap::new(),
            next_tick: 0,
        }
    }

    /// Number of entries currently stored (including not-yet-purged expired ones).
    #[must_use]
    pub fn len(&self) -> usize {
        self.map.len()
    }

    /// Returns `true` if the cache holds no entries.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// Removes every entry.
    pub fn clear(&mut self) {
        self.map.clear();
        self.order.clear();
    }

    fn bump_tick(&mut self) -> u64 {
        self.next_tick = self.next_tick.wrapping_add(1);
        self.next_tick
    }

    /// Returns a fresh copy of the value and marks it most-recently-used, or `None`
    /// if absent or expired (expired entries are removed).
    pub fn get(&mut self, key: &K, now: Instant) -> Option<V> {
        let tick = self.bump_tick();
        let slot = self.map.get_mut(key)?;
        self.order.remove(&slot.tick);
        if now >= slot.expires_at {
            self.map.remove(key);
            return None;
        }
        slot.tick = tick;
        self.order.insert(tick, key.clone());
        Some(slot.value.clone())
    }

    /// Inserts or replaces a value with the given TTL, evicting the least-recently-used
    /// entries when over capacity.
    pub fn insert(&mut self, key: K, value: V, ttl: Duration, now: Instant) {
        if self.capacity == 0 || ttl.is_zero() {
            return;
        }
        let tick = self.bump_tick();
        let expires_at = now.checked_add(ttl).unwrap_or(now);
        if let Some(old) = self.map.insert(
            key.clone(),
            Slot {
                value,
                expires_at,
                tick,
            },
        ) {
            self.order.remove(&old.tick);
        }
        self.order.insert(tick, key);

        while self.map.len() > self.capacity {
            match self.order.pop_first() {
                Some((_, lru_key)) => {
                    self.map.remove(&lru_key);
                }
                None => break,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn lru_eviction_order_and_recency() {
        let now = Instant::now();
        let ttl = Duration::from_secs(60);
        let mut cache = LruTtlCache::new(2);
        cache.insert("a", 1, ttl, now);
        cache.insert("b", 2, ttl, now);
        assert_eq!(cache.get(&"a", now), Some(1)); // "a" becomes MRU.
        cache.insert("c", 3, ttl, now); // Evicts LRU "b".
        assert_eq!(cache.get(&"b", now), None);
        assert_eq!(cache.get(&"a", now), Some(1));
        assert_eq!(cache.get(&"c", now), Some(3));
        assert_eq!(cache.len(), 2);
    }

    #[test]
    fn ttl_expiry_and_replace() {
        let now = Instant::now();
        let mut cache = LruTtlCache::new(10);
        cache.insert("k", 1, Duration::from_secs(5), now);
        assert_eq!(cache.get(&"k", now + Duration::from_secs(4)), Some(1));
        assert_eq!(cache.get(&"k", now + Duration::from_secs(5)), None);
        assert!(cache.is_empty());
        cache.insert("k", 2, Duration::from_secs(5), now);
        cache.insert("k", 3, Duration::from_secs(5), now);
        assert_eq!(cache.len(), 1);
        assert_eq!(cache.get(&"k", now), Some(3));
        cache.clear();
        assert!(cache.is_empty());
    }

    #[test]
    fn zero_capacity_disables_cache() {
        let now = Instant::now();
        let mut cache = LruTtlCache::new(0);
        cache.insert("k", 1, Duration::from_secs(5), now);
        assert_eq!(cache.get(&"k", now), None);
    }
}
