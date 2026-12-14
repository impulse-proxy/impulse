use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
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

pub struct QuicConnection<S> {
    pub connection_capacity_permit: Option<ConnectionCapacityPermit>,
    pub quic: quiche::Connection,
    pub h3: Option<quiche::h3::Connection>,
    pub h3_config: Arc<quiche::h3::Config>,
    pub streams: HashMap<u64, S>,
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
