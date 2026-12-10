#[cfg(feature = "scoped-rate-limit")]
use std::borrow::Cow;
#[cfg(feature = "scoped-rate-limit")]
use std::collections::HashSet;
#[cfg(feature = "connection-rate-limit")]
use std::net::IpAddr;
#[cfg(feature = "connection-rate-limit")]
use std::sync::OnceLock;
use std::{
    collections::{HashMap, hash_map::RandomState},
    hash::BuildHasher,
    sync::{
        Mutex,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[cfg(feature = "scoped-rate-limit")]
use impulse_contracts::{PluginRequestView, RouteId, ScopedRateLimitOutcome};
#[cfg(feature = "scoped-rate-limit")]
use impulse_policy::{
    RequestKeySpec, ScopedRateLimitIdentity, ScopedRateLimitKeyExtraction,
    extract_scoped_rate_limit_key,
};
#[cfg(feature = "scoped-rate-limit")]
use sha2::{Digest, Sha256};

#[cfg(feature = "connection-rate-limit")]
use crate::ConnectionRateLimitInput;
#[cfg(feature = "scoped-rate-limit")]
use crate::{
    ScopedRateLimitInput, ScopedRateLimitMissingIdentityInput, ScopedRateLimitOverflowInput,
    ScopedRateLimitScopeInput,
};

#[cfg(feature = "connection-rate-limit")]
const PER_SOURCE_RATE_DIVISOR: u32 = 10;
#[cfg(feature = "connection-rate-limit")]
const MAX_TRACKED_SOURCES: usize = 4_096;
#[cfg(feature = "scoped-rate-limit")]
const MAX_SCOPED_IDENTITY_BYTES: usize = 256;
#[cfg(feature = "connection-rate-limit")]
const SOURCE_IDLE_TTL: Duration = Duration::from_secs(300);
#[cfg(feature = "connection-rate-limit")]
const SOURCE_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(feature = "connection-rate-limit")]
const SOURCE_BUCKET_SHARDS: usize = 16;
#[cfg(feature = "connection-rate-limit")]
const CONNECTION_RATE_LIMIT_WORKER_SLOTS: usize = 256;
#[cfg(all(test, feature = "scoped-rate-limit"))]
const MAX_SCOPED_IDENTITIES_PER_RULE: usize = 1_024;
#[cfg(feature = "scoped-rate-limit")]
const SCOPED_IDENTITY_PRUNE_INTERVAL: Duration = Duration::from_secs(1);
#[cfg(feature = "scoped-rate-limit")]
const SCOPED_IDENTITY_BUCKET_SHARDS: usize = 16;
#[cfg(feature = "connection-rate-limit")]
pub(crate) enum ConnectionRateLimitRejection {
    Global,
    Source,
}

#[cfg(feature = "connection-rate-limit")]
pub(crate) struct ConnectionRateLimitRuntime {
    input: ConnectionRateLimitInput,
    exact_global: Option<Mutex<TokenBucket>>,
    workers: Box<[OnceLock<ConnectionRateLimitWorker>]>,
}

#[cfg(feature = "connection-rate-limit")]
struct ConnectionRateLimitWorker {
    global: Mutex<TokenBucket>,
    per_source: PerSourceTokenBucket,
}

#[cfg(feature = "connection-rate-limit")]
impl ConnectionRateLimitWorker {
    fn new(input: ConnectionRateLimitInput) -> Self {
        Self {
            global: Mutex::new(TokenBucket::new(input.requests_per_second, input.burst)),
            per_source: PerSourceTokenBucket::new(input.requests_per_second, input.burst),
        }
    }
}

#[cfg(feature = "connection-rate-limit")]
impl ConnectionRateLimitRuntime {
    pub(crate) fn new(input: ConnectionRateLimitInput) -> Self {
        Self {
            input,
            exact_global: input
                .exact_global
                .then(|| Mutex::new(TokenBucket::new(input.requests_per_second, input.burst))),
            workers: (0..CONNECTION_RATE_LIMIT_WORKER_SLOTS)
                .map(|_| OnceLock::new())
                .collect(),
        }
    }

    pub(crate) const fn input(&self) -> ConnectionRateLimitInput {
        self.input
    }

    pub(crate) fn admit(
        &self,
        source: Option<IpAddr>,
        worker_slot: usize,
    ) -> Result<(), ConnectionRateLimitRejection> {
        let worker = self.workers[worker_slot % self.workers.len()]
            .get_or_init(|| ConnectionRateLimitWorker::new(self.input));
        let mut global = self
            .exact_global
            .as_ref()
            .unwrap_or(&worker.global)
            .lock()
            .map_err(|_| ConnectionRateLimitRejection::Global)?;
        if !global.try_consume() {
            return Err(ConnectionRateLimitRejection::Global);
        }
        drop(global);

        if source.is_some_and(|source| !worker.per_source.try_consume(source)) {
            return Err(ConnectionRateLimitRejection::Source);
        }
        Ok(())
    }

    pub(crate) fn prune_expired(&self) {
        for worker in &self.workers {
            if let Some(worker) = worker.get() {
                worker.per_source.prune_expired();
            }
        }
    }
}

#[cfg(any(feature = "connection-rate-limit", feature = "scoped-rate-limit"))]
struct TokenBucket {
    burst: f64,
    rate_per_sec: f64,
    tokens: f64,
    last_refill: Instant,
}

#[cfg(any(feature = "connection-rate-limit", feature = "scoped-rate-limit"))]
impl TokenBucket {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        let burst = burst.max(1) as f64;
        Self {
            burst,
            rate_per_sec: rate_per_sec.max(1) as f64,
            tokens: burst,
            last_refill: Instant::now(),
        }
    }

    fn try_consume(&mut self) -> bool {
        let now = Instant::now();
        let refill = now
            .saturating_duration_since(self.last_refill)
            .as_secs_f64()
            * self.rate_per_sec;
        self.last_refill = now;

        if refill.is_finite() && refill > 0.0 {
            self.tokens = (self.tokens + refill).min(self.burst);
        } else if !refill.is_finite() {
            self.tokens = self.burst;
        }

        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

#[cfg(feature = "connection-rate-limit")]
struct PerSourceTokenBucket {
    hash_builder: RandomState,
    shards: Box<[Mutex<PerSourceTokenBucketShard>]>,
    live_buckets: AtomicUsize,
    prune_state: Mutex<PerSourcePruneState>,
    rate_per_sec: u32,
    burst: u32,
}

#[cfg(feature = "connection-rate-limit")]
#[derive(Default)]
struct PerSourceTokenBucketShard {
    buckets: HashMap<IpAddr, (TokenBucket, Instant)>,
}

#[cfg(any(feature = "connection-rate-limit", feature = "scoped-rate-limit"))]
struct PerSourcePruneState {
    last_pruned_at: Instant,
    next_shard: usize,
}

#[cfg(feature = "connection-rate-limit")]
impl PerSourceTokenBucket {
    fn new(rate_per_sec: u32, burst: u32) -> Self {
        Self {
            hash_builder: RandomState::new(),
            shards: (0..SOURCE_BUCKET_SHARDS)
                .map(|_| Mutex::new(PerSourceTokenBucketShard::default()))
                .collect(),
            live_buckets: AtomicUsize::new(0),
            prune_state: Mutex::new(PerSourcePruneState {
                last_pruned_at: Instant::now(),
                next_shard: 0,
            }),
            rate_per_sec: (rate_per_sec / PER_SOURCE_RATE_DIVISOR).max(1),
            burst: (burst / PER_SOURCE_RATE_DIVISOR).max(1),
        }
    }

    fn try_consume(&self, source: IpAddr) -> bool {
        let now = Instant::now();
        let shard_index = (self.hash_builder.hash_one(source) as usize) % self.shards.len();
        let mut shard = self.shards[shard_index]
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some((bucket, last_seen)) = shard.buckets.get_mut(&source) {
            *last_seen = now;
            return bucket.try_consume();
        }
        if self
            .live_buckets
            .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                (count < MAX_TRACKED_SOURCES).then_some(count + 1)
            })
            .is_err()
        {
            return false;
        }
        let (bucket, _) = shard
            .buckets
            .entry(source)
            .or_insert_with(|| (TokenBucket::new(self.rate_per_sec, self.burst), now));
        bucket.try_consume()
    }

    fn prune_expired(&self) {
        self.prune_expired_if_due(Instant::now());
    }

    fn prune_expired_if_due(&self, now: Instant) {
        let shard_index = {
            let Ok(mut state) = self.prune_state.try_lock() else {
                return;
            };
            if now.saturating_duration_since(state.last_pruned_at) < SOURCE_PRUNE_INTERVAL {
                return;
            }
            state.last_pruned_at = now;
            let shard_index = state.next_shard;
            state.next_shard = (state.next_shard + 1) % self.shards.len();
            shard_index
        };
        let Ok(mut shard) = self.shards[shard_index].try_lock() else {
            return;
        };
        let before = shard.buckets.len();
        shard.buckets.retain(|_, (_, last_seen)| {
            now.saturating_duration_since(*last_seen) < SOURCE_IDLE_TTL
        });
        self.live_buckets.fetch_sub(
            before.saturating_sub(shard.buckets.len()),
            Ordering::Relaxed,
        );
    }
}

#[cfg(feature = "scoped-rate-limit")]
pub(crate) enum ScopedRateLimitDecision {
    Admit,
    OverflowSkipped,
    Deny {
        retry_after_seconds: u32,
        reason: ScopedRateLimitOutcome,
    },
}

#[cfg(feature = "scoped-rate-limit")]
pub(crate) struct ScopedRateLimitRuntime {
    inputs: std::sync::Arc<[ScopedRateLimitInput]>,
    rules: Box<[ScopedRateLimitRule]>,
}

#[cfg(feature = "scoped-rate-limit")]
impl ScopedRateLimitRuntime {
    pub(crate) fn new(inputs: std::sync::Arc<[ScopedRateLimitInput]>) -> Self {
        let rules = inputs
            .iter()
            .cloned()
            .map(ScopedRateLimitRule::new)
            .collect();
        Self { inputs, rules }
    }

    pub(crate) fn inputs(&self) -> &[ScopedRateLimitInput] {
        &self.inputs
    }

    pub(crate) fn evaluate(&self, request: PluginRequestView<'_>) -> ScopedRateLimitDecision {
        let header_lookup = |name: &str| {
            request
                .header(name)
                .and_then(|value| std::str::from_utf8(value).ok())
        };
        let identity = ScopedRateLimitIdentity::new(
            request.route_id,
            request.method,
            request.path,
            request.authority,
            None,
            Some(request.peer_address),
            Some(&header_lookup),
        );

        let mut overflow_skipped = false;
        for rule in &self.rules {
            if !rule.applies_to(request.runtime_route_id) {
                continue;
            }
            // Invalid header bytes must not become a missing identity and bypass a rule.
            let identity_header = match rule.key.as_ref() {
                Some(RequestKeySpec::Header(name)) => Some(name.as_str()),
                Some(RequestKeySpec::Cookie(_)) => Some("cookie"),
                Some(RequestKeySpec::BearerToken) => Some("authorization"),
                None if matches!(rule.scope, ScopedRateLimitScopeInput::Token) => {
                    Some("authorization")
                }
                _ => None,
            };
            if identity_header
                .and_then(|name| request.header(name))
                .is_some_and(|value| std::str::from_utf8(value).is_err())
            {
                return ScopedRateLimitDecision::Deny {
                    reason: ScopedRateLimitOutcome::InvalidIdentity,
                    retry_after_seconds: rule.retry_after_seconds,
                };
            }
            let key = match rule.identity_key(&identity) {
                ScopedRateLimitKeyExtraction::Found(key) => key,
                ScopedRateLimitKeyExtraction::Missing
                    if matches!(
                        rule.missing_identity,
                        ScopedRateLimitMissingIdentityInput::Skip
                    ) =>
                {
                    continue;
                }
                missing_or_invalid => {
                    return ScopedRateLimitDecision::Deny {
                        reason: match missing_or_invalid {
                            ScopedRateLimitKeyExtraction::Missing => {
                                ScopedRateLimitOutcome::MissingIdentity
                            }
                            _ => ScopedRateLimitOutcome::InvalidIdentity,
                        },
                        retry_after_seconds: rule.retry_after_seconds,
                    };
                }
            };
            let identity_bytes = key.as_bytes();
            let digest = (!matches!(rule.scope, ScopedRateLimitScopeInput::Route))
                .then(|| Sha256::digest(identity_bytes));
            let store_key = digest.as_ref().map_or(identity_bytes, |digest| &digest[..]);
            if let Err(reason) = rule.store.try_consume(store_key) {
                if reason == ScopedRateLimitOutcome::IdentityCapacityExhausted
                    && matches!(rule.overflow, ScopedRateLimitOverflowInput::Skip)
                {
                    overflow_skipped = true;
                    continue;
                }
                return ScopedRateLimitDecision::Deny {
                    reason,
                    retry_after_seconds: rule.retry_after_seconds,
                };
            }
        }
        if overflow_skipped {
            ScopedRateLimitDecision::OverflowSkipped
        } else {
            ScopedRateLimitDecision::Admit
        }
    }

    pub(crate) fn prune_expired(&self) {
        for rule in &self.rules {
            rule.prune_expired();
        }
    }
}

#[cfg(feature = "scoped-rate-limit")]
struct ScopedRateLimitRule {
    scope: ScopedRateLimitScopeInput,
    key: Option<RequestKeySpec>,
    route_allowlist: HashSet<RouteId>,
    overflow: ScopedRateLimitOverflowInput,
    missing_identity: ScopedRateLimitMissingIdentityInput,
    retry_after_seconds: u32,
    store: ScopedIdentityStore,
}

#[cfg(feature = "scoped-rate-limit")]
impl ScopedRateLimitRule {
    fn new(input: ScopedRateLimitInput) -> Self {
        Self {
            scope: input.scope,
            key: input.key.as_deref().map(request_key_spec),
            route_allowlist: input.route_allowlist.into_vec().into_iter().collect(),
            overflow: input.overflow,
            missing_identity: input.missing_identity,
            retry_after_seconds: 1,
            store: ScopedIdentityStore::new(
                input.requests_per_second,
                input.burst,
                input.max_identities,
                input.idle_ttl,
            ),
        }
    }

    fn applies_to(&self, route: RouteId) -> bool {
        self.route_allowlist.is_empty() || self.route_allowlist.contains(&route)
    }

    fn prune_expired(&self) {
        self.store.prune_expired(self.store.idle_ttl);
    }

    fn identity_key<'a>(
        &self,
        context: &ScopedRateLimitIdentity<'a>,
    ) -> ScopedRateLimitKeyExtraction<'a> {
        if matches!(self.scope, ScopedRateLimitScopeInput::Route) {
            return context
                .route
                .map_or(ScopedRateLimitKeyExtraction::Missing, |route| {
                    ScopedRateLimitKeyExtraction::Found(Cow::Borrowed(route))
                });
        }

        let default = match self.scope {
            ScopedRateLimitScopeInput::Client => RequestKeySpec::PeerIp,
            ScopedRateLimitScopeInput::Tenant => RequestKeySpec::Authority,
            ScopedRateLimitScopeInput::Token => RequestKeySpec::BearerToken,
            ScopedRateLimitScopeInput::Route => unreachable!(),
        };
        match extract_scoped_rate_limit_key(self.key.as_ref().unwrap_or(&default), context) {
            found @ ScopedRateLimitKeyExtraction::Found(_) => found,
            ScopedRateLimitKeyExtraction::Invalid => ScopedRateLimitKeyExtraction::Invalid,
            ScopedRateLimitKeyExtraction::Missing => match self.missing_identity {
                ScopedRateLimitMissingIdentityInput::Reject
                | ScopedRateLimitMissingIdentityInput::Skip => {
                    ScopedRateLimitKeyExtraction::Missing
                }
                ScopedRateLimitMissingIdentityInput::PeerIp => {
                    extract_scoped_rate_limit_key(&RequestKeySpec::PeerIp, context)
                }
                ScopedRateLimitMissingIdentityInput::LegacyFallback => legacy_identity_key(context),
            },
        }
    }
}

#[cfg(feature = "scoped-rate-limit")]
fn legacy_identity_key<'a>(
    context: &ScopedRateLimitIdentity<'a>,
) -> ScopedRateLimitKeyExtraction<'a> {
    if let Some(authority) = context
        .authority
        .map(str::trim)
        .filter(|value| !value.is_empty())
    {
        return bounded_legacy_identity(Cow::Borrowed(authority));
    }
    let path = context.path.trim();
    if !path.is_empty() {
        return bounded_legacy_identity(Cow::Borrowed(path));
    }
    let method = context.method.trim();
    if !method.is_empty() {
        return bounded_legacy_identity(Cow::Owned(method.to_ascii_uppercase()));
    }
    ScopedRateLimitKeyExtraction::Missing
}

#[cfg(feature = "scoped-rate-limit")]
fn bounded_legacy_identity<'a>(value: Cow<'a, str>) -> ScopedRateLimitKeyExtraction<'a> {
    if value.len() > MAX_SCOPED_IDENTITY_BYTES {
        ScopedRateLimitKeyExtraction::Invalid
    } else {
        ScopedRateLimitKeyExtraction::Found(value)
    }
}

#[cfg(feature = "scoped-rate-limit")]
fn request_key_spec(raw: &str) -> RequestKeySpec {
    let normalized = raw.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "path" => RequestKeySpec::Path,
        "authority" => RequestKeySpec::Authority,
        "method" => RequestKeySpec::Method,
        "cid" => RequestKeySpec::Cid,
        "sticky-cid" => RequestKeySpec::StickyCid,
        "peer_ip" => RequestKeySpec::PeerIp,
        "client_ip" => RequestKeySpec::ClientIp,
        "bearer_token" => RequestKeySpec::BearerToken,
        _ => match raw.trim().split_once(':') {
            Some((source, name)) => match source.to_ascii_lowercase().as_str() {
                "cookie" => RequestKeySpec::Cookie(name.to_string()),
                "query" => RequestKeySpec::Query(name.to_string()),
                "header" => RequestKeySpec::Header(name.to_ascii_lowercase()),
                _ => RequestKeySpec::Header(normalized),
            },
            None => RequestKeySpec::Header(normalized),
        },
    }
}

#[cfg(feature = "scoped-rate-limit")]
type ScopedIdentityBuckets = HashMap<Box<[u8]>, (TokenBucket, Instant)>;
#[cfg(feature = "scoped-rate-limit")]
type ScopedIdentityShard = Mutex<ScopedIdentityBuckets>;

#[cfg(feature = "scoped-rate-limit")]
struct ScopedIdentityStore {
    hash_builder: RandomState,
    shards: Box<[ScopedIdentityShard]>,
    live_buckets: AtomicUsize,
    prune_state: Mutex<PerSourcePruneState>,
    max_identities: usize,
    idle_ttl: Duration,
    rate_per_sec: u32,
    burst: u32,
}

#[cfg(feature = "scoped-rate-limit")]
impl ScopedIdentityStore {
    fn new(rate_per_sec: u32, burst: u32, max_identities: usize, idle_ttl: Duration) -> Self {
        Self {
            hash_builder: RandomState::new(),
            shards: (0..SCOPED_IDENTITY_BUCKET_SHARDS)
                .map(|_| Mutex::new(HashMap::new()))
                .collect(),
            live_buckets: AtomicUsize::new(0),
            prune_state: Mutex::new(PerSourcePruneState {
                last_pruned_at: Instant::now(),
                next_shard: 0,
            }),
            max_identities: max_identities.max(1),
            idle_ttl,
            rate_per_sec: rate_per_sec.max(1),
            burst: burst.max(1),
        }
    }

    fn try_consume(&self, key: &[u8]) -> Result<(), ScopedRateLimitOutcome> {
        self.try_consume_at(key, Instant::now())
    }

    fn try_consume_at(&self, key: &[u8], now: Instant) -> Result<(), ScopedRateLimitOutcome> {
        let shard_index = (self.hash_builder.hash_one(key) as usize) % self.shards.len();
        for attempt in 0..2 {
            let mut shard = self.shards[shard_index]
                .lock()
                .map_err(|_| ScopedRateLimitOutcome::InternalFailure)?;
            if let Some((bucket, last_seen)) = shard.get_mut(key) {
                *last_seen = now;
                return if bucket.try_consume() {
                    Ok(())
                } else {
                    Err(ScopedRateLimitOutcome::BucketExhausted)
                };
            }
            if self
                .live_buckets
                .try_update(Ordering::AcqRel, Ordering::Acquire, |count| {
                    (count < self.max_identities).then_some(count + 1)
                })
                .is_ok()
            {
                shard.insert(
                    key.into(),
                    (TokenBucket::new(self.rate_per_sec, self.burst), now),
                );
                let (bucket, _) = shard
                    .get_mut(key)
                    .ok_or(ScopedRateLimitOutcome::InternalFailure)?;
                return if bucket.try_consume() {
                    Ok(())
                } else {
                    Err(ScopedRateLimitOutcome::BucketExhausted)
                };
            }
            drop(shard);
            if attempt == 0 {
                // Never hold the insertion shard while reclaiming other shards.
                self.reclaim_expired(now)?;
            }
        }
        Err(ScopedRateLimitOutcome::IdentityCapacityExhausted)
    }

    fn reclaim_expired(&self, now: Instant) -> Result<(), ScopedRateLimitOutcome> {
        for shard in &self.shards {
            let mut shard = match shard.try_lock() {
                Ok(shard) => shard,
                Err(std::sync::TryLockError::WouldBlock) => continue,
                Err(std::sync::TryLockError::Poisoned(_)) => {
                    return Err(ScopedRateLimitOutcome::InternalFailure);
                }
            };
            let before = shard.len();
            shard.retain(|_, (_, last_seen)| {
                now.saturating_duration_since(*last_seen) < self.idle_ttl
            });
            self.live_buckets
                .fetch_sub(before - shard.len(), Ordering::Relaxed);
        }
        Ok(())
    }

    fn prune_expired(&self, idle_ttl: Duration) {
        self.prune_expired_if_due(Instant::now(), idle_ttl);
    }

    fn prune_expired_if_due(&self, now: Instant, idle_ttl: Duration) {
        let shard_index = {
            let Ok(mut state) = self.prune_state.try_lock() else {
                return;
            };
            if now.saturating_duration_since(state.last_pruned_at) < SCOPED_IDENTITY_PRUNE_INTERVAL
            {
                return;
            }
            state.last_pruned_at = now;
            let shard_index = state.next_shard;
            state.next_shard = (state.next_shard + 1) % self.shards.len();
            shard_index
        };
        let Ok(mut shard) = self.shards[shard_index].try_lock() else {
            return;
        };
        let before = shard.len();
        shard.retain(|_, (_, last_seen)| now.saturating_duration_since(*last_seen) < idle_ttl);
        self.live_buckets
            .fetch_sub(before.saturating_sub(shard.len()), Ordering::Relaxed);
    }
}

#[cfg(all(test, feature = "connection-rate-limit"))]
mod connection_tests {
    use super::*;

    fn runtime(exact_global: bool) -> ConnectionRateLimitRuntime {
        ConnectionRateLimitRuntime::new(ConnectionRateLimitInput {
            requests_per_second: 1,
            burst: 2,
            exact_global,
        })
    }

    #[test]
    fn local_global_buckets_are_independent_per_worker() {
        let runtime = runtime(false);
        for worker_slot in [0, 1] {
            assert!(runtime.admit(None, worker_slot).is_ok());
            assert!(runtime.admit(None, worker_slot).is_ok());
            assert!(matches!(
                runtime.admit(None, worker_slot),
                Err(ConnectionRateLimitRejection::Global)
            ));
        }
    }

    #[test]
    fn exact_global_bucket_is_shared_by_every_worker() {
        let runtime = runtime(true);
        assert!(runtime.admit(None, 0).is_ok());
        assert!(runtime.admit(None, 1).is_ok());
        // The shared burst of two is used up, whichever worker asks next.
        for worker_slot in [0, 1, 2] {
            assert!(matches!(
                runtime.admit(None, worker_slot),
                Err(ConnectionRateLimitRejection::Global)
            ));
        }
    }

    #[test]
    fn worker_slots_wrap_around_the_slot_table() {
        let runtime = runtime(false);
        assert!(
            runtime
                .admit(None, CONNECTION_RATE_LIMIT_WORKER_SLOTS + 1)
                .is_ok()
        );
    }
}

#[cfg(all(test, feature = "scoped-rate-limit"))]
mod scoped_tests {
    use super::*;

    fn input(mode: ScopedRateLimitMissingIdentityInput, key: &str) -> ScopedRateLimitInput {
        ScopedRateLimitInput {
            name: "client-limit".to_string(),
            scope: ScopedRateLimitScopeInput::Client,
            requests_per_second: 1,
            burst: 1,
            key: Some(key.to_string()),
            route_allowlist: Box::new([]),
            idle_ttl: Duration::from_secs(300),
            missing_identity: mode,
            max_identities: MAX_SCOPED_IDENTITIES_PER_RULE,
            overflow: ScopedRateLimitOverflowInput::Reject,
        }
    }

    fn request<'a>(
        peer: &str,
        headers: Option<&'a impulse_contracts::PluginHeaderLookup<'a>>,
    ) -> PluginRequestView<'a> {
        PluginRequestView {
            request_id: 1,
            generation: 1,
            worker_slot: 0,
            runtime_route_id: RouteId::new(0),
            route_id: Some("api"),
            upstream_name: "api",
            method: "GET",
            path: "/api/items",
            authority: Some("api.example.com"),
            peer_address: peer.parse().expect("peer address"),
            headers,
            has_body: false,
            body_replayable: true,
            ingress_protocol: impulse_contracts::IngressProtocol::Http2,
        }
    }

    #[test]
    fn missing_headers_and_bearer_tokens_follow_configured_behavior() {
        use ScopedRateLimitMissingIdentityInput::*;
        for key in ["header:x-client-id", "bearer_token"] {
            for mode in [Reject, Skip, PeerIp, LegacyFallback] {
                let runtime = ScopedRateLimitRuntime::new(vec![input(mode, key)].into());
                let first = request("192.0.2.1:1234", None);
                let second = request("192.0.2.2:1234", None);
                assert_eq!(
                    matches!(runtime.evaluate(first), ScopedRateLimitDecision::Admit),
                    mode != Reject
                );
                assert_eq!(
                    matches!(runtime.evaluate(first), ScopedRateLimitDecision::Admit),
                    mode == Skip
                );
                assert_eq!(
                    matches!(runtime.evaluate(second), ScopedRateLimitDecision::Admit),
                    matches!(mode, Skip | PeerIp)
                );
            }
        }
    }

    #[test]
    fn skip_continues_to_other_rules() {
        let mut route = input(ScopedRateLimitMissingIdentityInput::Reject, "path");
        route.scope = ScopedRateLimitScopeInput::Route;
        route.key = None;
        let runtime = ScopedRateLimitRuntime::new(
            vec![
                input(
                    ScopedRateLimitMissingIdentityInput::Skip,
                    "header:x-client-id",
                ),
                route,
            ]
            .into(),
        );
        let request = request("192.0.2.1:1234", None);
        assert!(matches!(
            runtime.evaluate(request),
            ScopedRateLimitDecision::Admit
        ));
        assert!(matches!(
            runtime.evaluate(request),
            ScopedRateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn invalid_identities_never_use_missing_identity_fallback() {
        use ScopedRateLimitMissingIdentityInput::*;
        let oversized = vec![b'x'; 257];
        for (key, header, value) in [
            ("header:x-client-id", "x-client-id", oversized.as_slice()),
            ("header:x-client-id", "x-client-id", &[0xff][..]),
            ("bearer_token", "authorization", &b"Basic invalid"[..]),
            ("bearer_token", "authorization", &[0xff][..]),
            ("cookie:Session", "cookie", &[0xff][..]),
        ] {
            let lookup = |name: &str| (name == header).then_some(value);
            for mode in [Reject, Skip, PeerIp, LegacyFallback] {
                let runtime = ScopedRateLimitRuntime::new(vec![input(mode, key)].into());
                assert!(matches!(
                    runtime.evaluate(request("192.0.2.1:1234", Some(&lookup))),
                    ScopedRateLimitDecision::Deny { .. }
                ));
            }
        }
    }

    #[test]
    fn present_identity_keeps_one_budget_across_different_peers() {
        let lookup = |name: &str| (name == "x-client-id").then_some(&b"customer-a"[..]);
        let runtime = ScopedRateLimitRuntime::new(
            vec![input(
                ScopedRateLimitMissingIdentityInput::PeerIp,
                "header:x-client-id",
            )]
            .into(),
        );
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", Some(&lookup))),
            ScopedRateLimitDecision::Admit
        ));
        assert!(matches!(
            runtime.evaluate(request("192.0.2.2:1234", Some(&lookup))),
            ScopedRateLimitDecision::Deny { .. }
        ));
    }

    #[test]
    fn selectors_preserve_cookie_and_query_names_and_normalize_headers() {
        assert_eq!(
            request_key_spec("CoOkIe:Session"),
            RequestKeySpec::Cookie("Session".to_string())
        );
        assert_eq!(
            request_key_spec("QuErY:Tenant"),
            RequestKeySpec::Query("Tenant".to_string())
        );
        assert_eq!(
            request_key_spec("HEADER:X-Tenant"),
            RequestKeySpec::Header("x-tenant".to_string())
        );
    }

    #[test]
    fn full_table_reclaims_expired_entries_before_admitting_new_identity() {
        let ttl = Duration::from_secs(10);
        let store = ScopedIdentityStore::new(1, 2, 2, ttl);
        let start = Instant::now();
        assert_eq!(store.try_consume_at(b"old", start), Ok(()));
        assert_eq!(
            store.try_consume_at(b"active", start + Duration::from_secs(5)),
            Ok(())
        );
        assert_eq!(
            store.try_consume_at(b"new", start + Duration::from_secs(9)),
            Err(ScopedRateLimitOutcome::IdentityCapacityExhausted)
        );
        assert_eq!(store.try_consume_at(b"new", start + ttl), Ok(()));
        assert_eq!(store.live_buckets.load(Ordering::Relaxed), 2);
        let old_shard = (store.hash_builder.hash_one(&b"old"[..]) as usize) % store.shards.len();
        assert!(
            !store.shards[old_shard]
                .lock()
                .expect("shard")
                .contains_key(&b"old"[..])
        );
        let active_shard =
            (store.hash_builder.hash_one(&b"active"[..]) as usize) % store.shards.len();
        assert!(
            store.shards[active_shard]
                .lock()
                .expect("shard")
                .contains_key(&b"active"[..])
        );
    }

    #[test]
    fn overflow_skip_is_explicit_and_continues_to_later_rules() {
        let mut first = input(
            ScopedRateLimitMissingIdentityInput::PeerIp,
            "header:x-client-id",
        );
        first.max_identities = 1;
        first.overflow = ScopedRateLimitOverflowInput::Skip;
        let runtime = ScopedRateLimitRuntime::new(vec![first.clone()].into());
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", None)),
            ScopedRateLimitDecision::Admit
        ));
        assert!(matches!(
            runtime.evaluate(request("192.0.2.2:1234", None)),
            ScopedRateLimitDecision::OverflowSkipped
        ));
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", None)),
            ScopedRateLimitDecision::Deny {
                reason: ScopedRateLimitOutcome::BucketExhausted,
                ..
            }
        ));
        let mut second = input(ScopedRateLimitMissingIdentityInput::Reject, "path");
        second.scope = ScopedRateLimitScopeInput::Route;
        second.key = None;
        let runtime = ScopedRateLimitRuntime::new(vec![first, second].into());
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", None)),
            ScopedRateLimitDecision::Admit
        ));
        assert!(matches!(
            runtime.evaluate(request("192.0.2.2:1234", None)),
            ScopedRateLimitDecision::Deny {
                reason: ScopedRateLimitOutcome::BucketExhausted,
                ..
            }
        ));
    }

    #[test]
    fn concurrent_new_identities_do_not_exceed_configured_capacity() {
        let store =
            std::sync::Arc::new(ScopedIdentityStore::new(1, 2, 2, Duration::from_secs(300)));
        let barrier = std::sync::Arc::new(std::sync::Barrier::new(8));
        let threads = (0usize..8)
            .map(|key| {
                let store = std::sync::Arc::clone(&store);
                let barrier = std::sync::Arc::clone(&barrier);
                std::thread::spawn(move || {
                    barrier.wait();
                    store.try_consume(&key.to_be_bytes())
                })
            })
            .collect::<Vec<_>>();
        let results = threads
            .into_iter()
            .map(|thread| thread.join().expect("worker"))
            .collect::<Vec<_>>();
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 2);
        assert_eq!(store.live_buckets.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn full_identity_table_preserves_existing_buckets_and_reports_capacity() {
        let store = ScopedIdentityStore::new(
            1,
            2,
            MAX_SCOPED_IDENTITIES_PER_RULE,
            Duration::from_secs(300),
        );
        for key in 0..MAX_SCOPED_IDENTITIES_PER_RULE {
            assert_eq!(store.try_consume(&key.to_be_bytes()), Ok(()));
        }
        assert_eq!(
            store.try_consume(b"new-client"),
            Err(ScopedRateLimitOutcome::IdentityCapacityExhausted)
        );
        assert_eq!(store.try_consume(&0usize.to_be_bytes()), Ok(()));
        assert_eq!(
            store.try_consume(&0usize.to_be_bytes()),
            Err(ScopedRateLimitOutcome::BucketExhausted)
        );
    }

    #[test]
    fn poisoned_identity_shard_reports_internal_failure() {
        let store = ScopedIdentityStore::new(
            1,
            2,
            MAX_SCOPED_IDENTITIES_PER_RULE,
            Duration::from_secs(300),
        );
        let key = b"client";
        let shard = (store.hash_builder.hash_one(key.as_slice()) as usize) % store.shards.len();
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = store.shards[shard].lock().expect("lock shard");
            panic!("poison shard for regression coverage");
        }));
        assert!(result.is_err());
        assert_eq!(
            store.try_consume(key),
            Err(ScopedRateLimitOutcome::InternalFailure)
        );
    }

    #[test]
    fn capacity_and_internal_failures_still_deny_requests() {
        let runtime = ScopedRateLimitRuntime::new(
            vec![input(
                ScopedRateLimitMissingIdentityInput::PeerIp,
                "header:x-client-id",
            )]
            .into(),
        );
        runtime.rules[0]
            .store
            .live_buckets
            .store(MAX_SCOPED_IDENTITIES_PER_RULE, Ordering::Relaxed);
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", None)),
            ScopedRateLimitDecision::Deny {
                reason: ScopedRateLimitOutcome::IdentityCapacityExhausted,
                retry_after_seconds: 1
            }
        ));
        for shard in &runtime.rules[0].store.shards {
            let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                let _guard = shard.lock().expect("lock shard");
                panic!("poison shard for regression coverage");
            }));
            assert!(result.is_err());
        }
        assert!(matches!(
            runtime.evaluate(request("192.0.2.1:1234", None)),
            ScopedRateLimitDecision::Deny {
                reason: ScopedRateLimitOutcome::InternalFailure,
                retry_after_seconds: 1
            }
        ));
    }

    #[test]
    fn identity_store_enforces_one_budget_per_key() {
        let store = ScopedIdentityStore::new(
            1,
            2,
            MAX_SCOPED_IDENTITIES_PER_RULE,
            Duration::from_secs(300),
        );
        assert_eq!(store.try_consume(b"tenant-a"), Ok(()));
        assert_eq!(store.try_consume(b"tenant-a"), Ok(()));
        assert_eq!(
            store.try_consume(b"tenant-a"),
            Err(ScopedRateLimitOutcome::BucketExhausted)
        );
        // A different identity has its own bucket.
        assert_eq!(store.try_consume(b"tenant-b"), Ok(()));
    }
}
