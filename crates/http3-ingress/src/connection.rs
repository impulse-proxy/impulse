use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Instant,
};

/// Shared listener-scoped active-connection budget.
///
/// Clones share one counter, allowing independent worker shards to enforce a
/// single listener-group ceiling.
pub struct ConnectionCapacity {
    active: std::sync::atomic::AtomicUsize,
    limit: std::sync::atomic::AtomicUsize,
}

impl ConnectionCapacity {
    #[must_use]
    pub fn new(limit: usize) -> Self {
        Self {
            active: std::sync::atomic::AtomicUsize::new(0),
            limit: std::sync::atomic::AtomicUsize::new(limit.max(1)),
        }
    }

    pub fn set_limit(&self, limit: usize) {
        self.limit
            .store(limit.max(1), std::sync::atomic::Ordering::Release);
    }

    pub fn try_acquire(self: &std::sync::Arc<Self>) -> Option<ConnectionCapacityPermit> {
        use std::sync::atomic::Ordering;
        let mut active = self.active.load(Ordering::Acquire);
        loop {
            if active >= self.limit.load(Ordering::Acquire) {
                return None;
            }
            match self.active.compare_exchange_weak(
                active,
                active + 1,
                Ordering::AcqRel,
                Ordering::Acquire,
            ) {
                Ok(_) => return Some(ConnectionCapacityPermit(std::sync::Arc::clone(self))),
                Err(actual) => active = actual,
            }
        }
    }
}

pub struct ConnectionCapacityPermit(std::sync::Arc<ConnectionCapacity>);

impl Drop for ConnectionCapacityPermit {
    fn drop(&mut self) {
        self.0
            .active
            .fetch_sub(1, std::sync::atomic::Ordering::AcqRel);
    }
}

/// A stream map that keeps a shared active-stream count in sync with its contents.
pub struct ActiveStreams<S> {
    streams: HashMap<u64, S>,
    active_count: Arc<AtomicUsize>,
}

impl<S> ActiveStreams<S> {
    #[must_use]
    pub fn new() -> Self {
        Self::with_counter(Arc::new(AtomicUsize::new(0)))
    }

    #[must_use]
    pub fn with_counter(active_count: Arc<AtomicUsize>) -> Self {
        Self {
            streams: HashMap::new(),
            active_count,
        }
    }

    pub fn insert(&mut self, stream_id: u64, stream: S) -> Option<S> {
        let previous = self.streams.insert(stream_id, stream);
        if previous.is_none() {
            self.active_count.fetch_add(1, Ordering::Relaxed);
        }
        previous
    }

    pub fn remove(&mut self, stream_id: &u64) -> Option<S> {
        let removed = self.streams.remove(stream_id);
        if removed.is_some() {
            self.active_count.fetch_sub(1, Ordering::Relaxed);
        }
        removed
    }

    pub fn get_mut(&mut self, stream_id: &u64) -> Option<&mut S> {
        self.streams.get_mut(stream_id)
    }

    pub fn values_mut(&mut self) -> std::collections::hash_map::ValuesMut<'_, u64, S> {
        self.streams.values_mut()
    }

    pub fn iter_mut(&mut self) -> std::collections::hash_map::IterMut<'_, u64, S> {
        self.streams.iter_mut()
    }

    pub fn copy_stream_ids_into(&self, stream_ids: &mut Vec<u64>) {
        stream_ids.clear();
        stream_ids.extend(self.streams.keys().copied());
    }

    pub fn retain(&mut self, mut keep: impl FnMut(&u64, &mut S) -> bool) {
        let before = self.streams.len();
        self.streams.retain(|id, stream| keep(id, stream));
        let removed = before - self.streams.len();
        self.active_count.fetch_sub(removed, Ordering::Relaxed);
    }

    pub fn clear(&mut self) {
        let removed = self.streams.len();
        self.streams.clear();
        self.active_count.fetch_sub(removed, Ordering::Relaxed);
    }

    /// Move this map's contribution from its current tracker to a registry tracker.
    pub fn set_counter(&mut self, active_count: Arc<AtomicUsize>) {
        if Arc::ptr_eq(&self.active_count, &active_count) {
            return;
        }
        let count = self.streams.len();
        self.active_count.fetch_sub(count, Ordering::Relaxed);
        active_count.fetch_add(count, Ordering::Relaxed);
        self.active_count = active_count;
    }
}

impl<S> Default for ActiveStreams<S> {
    fn default() -> Self {
        Self::new()
    }
}

impl<S> Deref for ActiveStreams<S> {
    type Target = HashMap<u64, S>;

    fn deref(&self) -> &Self::Target {
        &self.streams
    }
}

impl<S> Drop for ActiveStreams<S> {
    fn drop(&mut self) {
        self.active_count
            .fetch_sub(self.streams.len(), Ordering::Relaxed);
    }
}

#[cfg(test)]
mod capacity_tests {
    use std::sync::Arc;

    use super::ConnectionCapacity;

    #[test]
    fn listener_capacity_is_shared_and_released_by_permit_drop() {
        let capacity = Arc::new(ConnectionCapacity::new(1));
        let worker_a = Arc::clone(&capacity);
        let worker_b = Arc::clone(&capacity);

        let permit = worker_a.try_acquire().expect("first admission should fit");
        assert!(worker_b.try_acquire().is_none());
        drop(permit);
        assert!(worker_b.try_acquire().is_some());
    }

    #[test]
    fn lowering_listener_capacity_blocks_new_admissions_until_recovery() {
        let capacity = Arc::new(ConnectionCapacity::new(2));
        let first = capacity.try_acquire().expect("first admission should fit");
        let second = capacity.try_acquire().expect("second admission should fit");

        capacity.set_limit(1);
        assert!(capacity.try_acquire().is_none());
        drop(second);
        assert!(capacity.try_acquire().is_none());
        drop(first);
        assert!(capacity.try_acquire().is_some());
    }
}

#[cfg(test)]
mod active_stream_tests {
    use std::sync::{Arc, atomic::AtomicUsize};

    use super::ActiveStreams;

    #[test]
    fn active_stream_count_tracks_map_mutations() {
        let count = Arc::new(AtomicUsize::new(0));
        let mut streams = ActiveStreams::with_counter(Arc::clone(&count));

        assert_eq!(streams.insert(1, "first"), None);
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(streams.insert(1, "replacement"), Some("first"));
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(streams.remove(&2), None);
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
        assert_eq!(streams.remove(&1), Some("replacement"));
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);

        streams.insert(2, "second");
        streams.insert(3, "third");
        streams.retain(|id, _| *id == 2);
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 1);
        streams.clear();
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn active_stream_count_is_released_when_map_drops() {
        let count = Arc::new(AtomicUsize::new(0));
        {
            let mut streams = ActiveStreams::with_counter(Arc::clone(&count));
            streams.insert(1, ());
            streams.insert(2, ());
            assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 2);
        }
        assert_eq!(count.load(std::sync::atomic::Ordering::Relaxed), 0);
    }

    #[test]
    fn moving_map_to_registry_tracker_preserves_its_contribution() {
        let local_count = Arc::new(AtomicUsize::new(0));
        let registry_count = Arc::new(AtomicUsize::new(0));
        let mut streams = ActiveStreams::with_counter(Arc::clone(&local_count));
        streams.insert(1, ());

        streams.set_counter(Arc::clone(&registry_count));
        assert_eq!(local_count.load(std::sync::atomic::Ordering::Relaxed), 0);
        assert_eq!(registry_count.load(std::sync::atomic::Ordering::Relaxed), 1);

        drop(streams);
        assert_eq!(registry_count.load(std::sync::atomic::Ordering::Relaxed), 0);
    }
}

pub struct QuicConnection<S> {
    pub connection_capacity_permit: Option<ConnectionCapacityPermit>,
    pub quic: quiche::Connection,
    pub h3: Option<quiche::h3::Connection>,
    pub h3_config: Arc<quiche::h3::Config>,
    pub streams: ActiveStreams<S>,
    pub stream_id_scratch: Vec<u64>,
    pub requests_seen: u64,
    pub peer_address: SocketAddr,
    pub last_activity: Instant,
    pub primary_scid: Arc<[u8]>,
    pub original_dcid: Option<Arc<[u8]>>,
    pub routing_scids: HashSet<Arc<[u8]>>,
    pub packets_since_rotation: u64,
    pub last_scid_rotation: Instant,
    pub tls_observed: bool,
    pub tls_handshake_failure_recorded: bool,
    pub tls_client_auth_failure_recorded: bool,
    pub last_peer_error_snapshot: Option<QuicConnectionErrorSnapshot>,
    pub last_local_error_snapshot: Option<QuicConnectionErrorSnapshot>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct QuicConnectionErrorSnapshot {
    pub is_app: bool,
    pub error_code: u64,
    pub reason: Vec<u8>,
}
