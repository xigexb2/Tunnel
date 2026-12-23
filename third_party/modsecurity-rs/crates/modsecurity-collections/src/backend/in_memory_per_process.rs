//! The in-memory collection backend, local to the process.
//!
//! The entries are kept sorted by key, as in the LMDB and redb files, so
//! every backend gives the values of a compartment in the same order. An
//! expired entry is invisible to readers. The reader that meets one
//! deletes it; keys nobody reads again (a client seen once, under
//! `initcol:ip=%{REMOTE_ADDR}` with `expirevar`) are deleted by a sweep
//! of the whole map, which a write that adds an entry runs once the map
//! has grown to twice what the last sweep left (and at least
//! `FIRST_SWEEP` entries): its cost is spread over the writes that
//! filled the map, a constant per write.

use std::collections::BTreeMap;
use std::sync::RwLock;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, SystemTime};

use crate::KeyExclusions;
use crate::backend::collection_data::CollectionData;
use crate::{Collection, StorageError};
use modsecurity_native::regex::Regex;
use modsecurity_types::variable_value::VariableValue;

/// The number of entries at which the first sweep runs.
const FIRST_SWEEP: usize = 1024;

type Map = BTreeMap<Vec<u8>, CollectionData>;

/// Process local collection: a sorted map guarded by a reader/writer lock.
/// Keys are bytes, compared exactly (see `compartment_key` for the case
/// of names).
pub struct InMemoryPerProcess {
    name: String,
    map: RwLock<Map>,
    /// The number of entries at which the next sweep runs (only changed
    /// under the write lock).
    next_sweep: AtomicUsize,
}

impl InMemoryPerProcess {
    pub fn new(name: &str) -> Self {
        InMemoryPerProcess { name: name.to_string(), map: RwLock::default(), next_sweep: AtomicUsize::new(FIRST_SWEEP) }
    }

    /// The entry of `key`, added (as `data`) if there is none; the map is
    /// swept first when it is time to.
    fn entry<'m>(&self, m: &'m mut Map, key: &[u8], data: impl FnOnce() -> CollectionData) -> &'m mut CollectionData {
        if !m.contains_key(key) && m.len() + 1 >= self.next_sweep.load(Ordering::Relaxed) {
            let now = SystemTime::now();
            m.retain(|_, d| !d.is_expired_at(now));
            self.next_sweep.store(FIRST_SWEEP.max((m.len() + 1).saturating_mul(2)), Ordering::Relaxed);
        }
        m.entry(key.to_vec()).or_insert_with(data)
    }

    #[cfg(test)]
    /// The number of entries stored, live or expired.
    fn len(&self) -> usize {
        self.read().len()
    }

    fn write(&self) -> std::sync::RwLockWriteGuard<'_, Map> {
        self.map.write().unwrap_or_else(|e| e.into_inner())
    }

    fn read(&self) -> std::sync::RwLockReadGuard<'_, Map> {
        self.map.read().unwrap_or_else(|e| e.into_inner())
    }

    /// Deletes the keys of `expired` that are still expired (a key may
    /// have been written again since it was seen), under one lock.
    fn purge(&self, expired: Vec<Vec<u8>>) {
        if expired.is_empty() {
            return;
        }
        let mut m = self.write();
        for key in expired {
            if m.get(&key).is_some_and(CollectionData::is_expired) {
                m.remove(&key);
            }
        }
    }
}

impl Collection for InMemoryPerProcess {
    fn set(&self, key: &[u8], value: &[u8], timeout: Option<Duration>) -> Result<(), StorageError> {
        self.entry(&mut self.write(), key, CollectionData::default).set_value(value, timeout);
        Ok(())
    }

    fn update(
        &self,
        key: &[u8],
        compute: &mut dyn FnMut(Option<&[u8]>) -> Vec<u8>,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, StorageError> {
        // Under the write lock from the read to the write.
        let mut m = self.write();
        let d = self.entry(&mut m, key, CollectionData::default);
        if d.is_expired() {
            *d = CollectionData::default();
        }
        let value = compute(d.value.as_deref());
        d.set_value(&value, timeout);
        Ok(value)
    }

    fn remove(&self, key: &[u8]) -> Result<(), StorageError> {
        self.write().remove(key);
        Ok(())
    }

    fn set_expiry(&self, key: &[u8], expiry_seconds: u64, timeout: Option<Duration>) -> Result<(), StorageError> {
        // An expiry may be set for a key that has no value (yet).
        self.entry(&mut self.write(), key, CollectionData::default).set_expiry(expiry_seconds, timeout);
        Ok(())
    }

    fn get(&self, var: &[u8]) -> Result<Option<Vec<u8>>, StorageError> {
        let found = self.read().get(var).cloned();
        match found {
            Some(d) if d.is_expired() => {
                self.purge(vec![var.to_vec()]);
                Ok(None)
            }
            Some(d) => Ok(d.value),
            None => Ok(None),
        }
    }

    fn resolve_key(&self, key: &[u8], l: &mut Vec<VariableValue>) -> Result<(), StorageError> {
        let found = self.read().get(key).cloned();
        match found {
            Some(d) if d.is_expired() => self.purge(vec![key.to_vec()]),
            Some(CollectionData { value: Some(value), .. }) => {
                l.push(VariableValue::with_collection(self.name.as_bytes(), key, &value));
            }
            _ => {}
        }
        Ok(())
    }

    fn resolve_names(
        &self,
        prefix: &[u8],
        names: Option<&Regex>,
        l: &mut Vec<VariableValue>,
        ke: &KeyExclusions,
    ) -> Result<(), StorageError> {
        let mut expired = Vec::new();
        let start = l.len();
        {
            let m = self.read();
            for (k, d) in m.range(prefix.to_vec()..).take_while(|(k, _)| k.starts_with(prefix)) {
                let name = &k[prefix.len()..];
                if names.is_some_and(|r| !r.is_match(name)) || ke.excludes(name) {
                    continue;
                }
                if d.is_expired() {
                    expired.push(k.clone());
                } else if let Some(value) = &d.value {
                    l.push(VariableValue::with_collection(self.name.as_bytes(), k, value));
                }
            }
        }
        l[start..].reverse();
        self.purge(expired);
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn expiry_only_and_empty_values_remain_distinct() {
        let collection = InMemoryPerProcess::new("TX");
        collection.set_expiry(b"key", 100, None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), None);
        collection.set(b"key", b"", None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), Some(Vec::new()));
        collection.set_expiry(b"key", 0, None).unwrap();
        assert_eq!(collection.get(b"key").unwrap(), None);
    }

    /// Keys that expire and are never read again are deleted by the writes
    /// that follow; live keys stay, and the sweeps keep the map within
    /// twice its live entries (or the first sweep's size).
    #[test]
    fn expired_keys_nobody_reads_are_swept() {
        let collection = InMemoryPerProcess::new("IP");
        let key = |n: usize| format!("client-{n}::timeout").into_bytes();
        for n in 0..10 * FIRST_SWEEP {
            collection.set(&key(n), b"1", None).unwrap();
            // Expired at once: a time that has passed when it is read.
            collection.set_expiry(&key(n), 0, None).unwrap();
            assert!(collection.len() <= FIRST_SWEEP, "{n}: {}", collection.len());
        }

        // With live keys among them: the live ones stay, the map stays
        // within twice what is live (plus one sweep's worth of writes).
        let live = |n: usize| format!("live-{n}").into_bytes();
        for n in 0..3 * FIRST_SWEEP {
            collection.set(&live(n), b"live", None).unwrap();
            collection.set_expiry(&live(n), 1000, None).unwrap();
            collection.set(&key(n), b"1", None).unwrap();
            collection.set_expiry(&key(n), 0, None).unwrap();
        }
        assert!(collection.len() <= 2 * 3 * FIRST_SWEEP, "{}", collection.len());
        for n in 0..3 * FIRST_SWEEP {
            assert_eq!(collection.get(&live(n)).unwrap(), Some(b"live".to_vec()));
            assert_eq!(collection.get(&key(n)).unwrap(), None);
        }
        // The reads deleted the expired keys the sweeps had not reached.
        assert_eq!(collection.len(), 3 * FIRST_SWEEP);
    }
}
