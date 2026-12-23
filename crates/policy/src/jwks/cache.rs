use super::*;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum JwtJwksCacheState {
    NeverFetched,
    Fresh,
    Stale,
    RefreshFailedRetained,
    QuarantinedRetained,
    EmptyUnusable,
}

#[derive(Clone, PartialEq, Eq)]
pub struct JwtJwksSourceConfig {
    pub generation: u64,
    pub source_identity: String,
    pub jwks_url: String,
    pub allowed_algorithms: Vec<JwtAlgorithm>,
    pub refresh_interval: Duration,
    pub request_timeout: Duration,
    pub cache_ttl: Duration,
    pub stale_if_error: Duration,
    pub startup_behavior: JwksStartupBehavior,
}

impl std::fmt::Debug for JwtJwksSourceConfig {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("JwtJwksSourceConfig")
            .field("generation", &self.generation)
            .field("source_identity", &self.source_identity)
            .field("jwks_url", &self.public_endpoint())
            .field("allowed_algorithms", &self.allowed_algorithms)
            .field("refresh_interval", &self.refresh_interval)
            .field("request_timeout", &self.request_timeout)
            .field("cache_ttl", &self.cache_ttl)
            .field("stale_if_error", &self.stale_if_error)
            .field("startup_behavior", &self.startup_behavior)
            .finish()
    }
}

impl JwtJwksSourceConfig {
    pub fn from_jwt(jwt: &RuntimeJwtAuth) -> Option<Self> {
        let jwks_url = jwt.jwks_url.as_ref()?.to_string();
        let mut allowed_algorithms = jwt
            .allowed_algorithms
            .iter()
            .copied()
            .filter(|algorithm| matches!(algorithm, JwtAlgorithm::Rs256 | JwtAlgorithm::Es256))
            .collect::<Vec<_>>();
        allowed_algorithms.sort_by_key(|algorithm| jwt_algorithm_name(*algorithm));
        allowed_algorithms.dedup();
        Some(Self {
            generation: 0,
            source_identity: jwt_jwks_source_identity(&jwks_url, &allowed_algorithms),
            jwks_url,
            allowed_algorithms,
            refresh_interval: jwt.jwks_refresh_interval,
            request_timeout: jwt.jwks_request_timeout,
            cache_ttl: jwt.jwks_cache_ttl,
            stale_if_error: jwt.jwks_stale_if_error,
            startup_behavior: jwt.jwks_startup_behavior.clone(),
        })
    }

    pub(super) fn on_demand_refresh_cooldown(&self) -> Duration {
        self.refresh_interval
            .min(Duration::from_secs(30))
            .max(Duration::from_secs(5))
    }

    pub fn public_endpoint(&self) -> String {
        jwt_jwks_public_endpoint(&self.jwks_url)
    }
}

#[derive(Debug, Clone)]
pub struct JwtJwksCacheEntry {
    pub source: JwtJwksSourceConfig,
    pub state: JwtJwksCacheState,
    pub active_keys: Vec<JwtJwksActiveKey>,
    pub compiled_keys: Arc<[JwtJwksCompiledKey]>,
    pub refresh_in_flight: bool,
    pub last_refresh_started_at: Option<Instant>,
    pub last_refresh_started_wall: Option<SystemTime>,
    pub last_refresh_completed_at: Option<Instant>,
    pub last_refresh_completed_wall: Option<SystemTime>,
    pub last_success_at: Option<Instant>,
    pub last_success_wall: Option<SystemTime>,
    pub last_failure_at: Option<Instant>,
    pub last_failure_wall: Option<SystemTime>,
    pub last_error: Option<String>,
    pub last_failure_reason: Option<JwtJwksFetchFailureReason>,
    pub next_on_demand_refresh_at: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct JwtJwksCacheSnapshot {
    pub source: JwtJwksSourceConfig,
    pub state: JwtJwksCacheState,
    pub active_keys: Vec<RuntimeJwtVerificationKey>,
    pub compiled_keys: Arc<[JwtJwksCompiledKey]>,
    pub last_error: Option<String>,
    pub last_failure_reason: Option<JwtJwksFetchFailureReason>,
    pub last_success_at: Option<Instant>,
    pub last_refresh_started_wall: Option<SystemTime>,
    pub last_success_wall: Option<SystemTime>,
}

#[derive(Debug, Clone)]
pub struct JwtJwksActiveKey {
    pub key: RuntimeJwtVerificationKey,
    pub retained_until: Option<Instant>,
}

#[derive(Debug, Clone)]
pub struct JwtJwksCompiledKey {
    pub kid: Option<String>,
    pub algorithm: JwtAlgorithm,
    pub key: Arc<crate::JwtVerificationKey<'static>>,
    retained_until: Option<Instant>,
}

impl JwtJwksCompiledKey {
    pub fn is_valid_at(&self, now: Instant) -> bool {
        self.retained_until.is_none_or(|until| now <= until)
    }
}

pub struct JwtJwksSharedCache {
    #[doc(hidden)]
    pub entries: RwLock<HashMap<String, JwtJwksCacheEntry>>,
}

fn compile_jwks_keys(
    active_keys: &[JwtJwksActiveKey],
    allowed_algorithms: &[JwtAlgorithm],
) -> Arc<[JwtJwksCompiledKey]> {
    Arc::from(
        active_keys
            .iter()
            .filter_map(|active| {
                let metadata = match super::static_key_metadata(&active.key) {
                    Ok(metadata) => metadata,
                    Err(failure) => {
                        log::warn!(
                            "Unable to compile accepted JWKS key: {}",
                            failure.reason.as_str()
                        );
                        return None;
                    }
                };
                let configured_algorithm = match &active.key {
                    RuntimeJwtVerificationKey::Pem { alg, .. }
                    | RuntimeJwtVerificationKey::Jwk { alg, .. } => *alg,
                };
                let algorithms = configured_algorithm
                    .map(|algorithm| vec![algorithm])
                    .unwrap_or_else(|| allowed_algorithms.to_vec());
                let mut compiled = None;
                for algorithm in algorithms {
                    match super::parse_static_verification_key(&active.key, algorithm) {
                        Ok(key) => {
                            compiled = Some((algorithm, key));
                            break;
                        }
                        Err(failure)
                            if failure.reason != JwtValidationFailureReason::InvalidKeyType =>
                        {
                            log::warn!(
                                "Unable to compile accepted JWKS key: {}",
                                failure.reason.as_str()
                            );
                            return None;
                        }
                        Err(_) => {}
                    }
                }
                let Some((algorithm, key)) = compiled else {
                    log::warn!("Unable to compile accepted JWKS key: no compatible algorithm");
                    return None;
                };
                Some(JwtJwksCompiledKey {
                    kid: metadata.kid,
                    algorithm,
                    key: Arc::new(key),
                    retained_until: active.retained_until,
                })
            })
            .collect::<Vec<_>>()
            .into_boxed_slice(),
    )
}

static JWT_JWKS_SHARED_CACHE: OnceLock<JwtJwksSharedCache> = OnceLock::new();
static JWT_JWKS_ACTIVE_GENERATION: AtomicU64 = AtomicU64::new(0);
pub(super) static JWT_JWKS_HTTP_CLIENT: OnceLock<JwtJwksHttpClient> = OnceLock::new();
static JWT_JWKS_METRICS_SINK: OnceLock<RwLock<Weak<Metrics>>> = OnceLock::new();
type JwtJwksFetchScript = Mutex<HashMap<String, VecDeque<Result<Value, JwtJwksFetchFailure>>>>;
pub(super) static JWT_JWKS_FETCH_SCRIPT: OnceLock<JwtJwksFetchScript> = OnceLock::new();

pub(super) const MAX_JWKS_BODY_BYTES: usize = 256 * 1024;

impl JwtJwksSharedCache {
    pub fn shared() -> &'static Self {
        JWT_JWKS_SHARED_CACHE.get_or_init(|| Self {
            entries: RwLock::new(HashMap::new()),
        })
    }

    pub fn activate_generation(&self, generation: u64) {
        JWT_JWKS_ACTIVE_GENERATION.store(generation, Ordering::Release);
    }

    pub fn register_source(&self, source: JwtJwksSourceConfig) {
        let Ok(mut entries) = self.entries.write() else {
            log::error!(
                "JWKS cache lock poisoned; skipping source registration source_id={}",
                source.source_identity
            );
            return;
        };
        entries
            .entry(source.source_identity.clone())
            .and_modify(|entry| {
                merge_jwks_source_config(&mut entry.source, &source);
            })
            .or_insert_with(|| new_jwks_cache_entry(source));
    }

    pub fn register_sources<'a, I>(&self, sources: I)
    where
        I: IntoIterator<Item = &'a JwtJwksSourceConfig>,
    {
        let Ok(mut entries) = self.entries.write() else {
            log::error!("JWKS cache lock poisoned; skipping source registration");
            return;
        };

        for source in sources {
            entries
                .entry(source.source_identity.clone())
                .and_modify(|entry| {
                    merge_jwks_source_config(&mut entry.source, source);
                })
                .or_insert_with(|| new_jwks_cache_entry(source.clone()));
        }
    }

    pub fn reconcile_sources<'a, I>(&self, generation: u64, active_sources: I)
    where
        I: IntoIterator<Item = &'a JwtJwksSourceConfig>,
    {
        self.activate_generation(generation);
        let active_sources = active_sources
            .into_iter()
            .map(|source| (source.source_identity.clone(), source.clone()))
            .collect::<HashMap<_, _>>();
        let active_source_ids = active_sources.keys().cloned().collect::<HashSet<_>>();

        let Ok(mut entries) = self.entries.write() else {
            log::error!("JWKS cache lock poisoned; skipping source reconciliation");
            return;
        };

        let before = entries.len();
        entries.retain(|source_identity, _| active_source_ids.contains(source_identity));
        for (source_identity, source) in active_sources {
            entries
                .entry(source_identity)
                .and_modify(|entry| {
                    if entry.source.generation != source.generation {
                        entry.refresh_in_flight = false;
                    }
                    merge_jwks_source_config(&mut entry.source, &source);
                })
                .or_insert_with(|| new_jwks_cache_entry(source));
        }
        let removed = before.saturating_sub(entries.len());
        drop(entries);

        if let Some(metrics) = current_jwt_jwks_metrics() {
            metrics
                .runtime_observations()
                .reconcile_jwks_sources(active_source_ids.iter().map(String::as_str));
        }

        if removed > 0 {
            log::debug!("JWKS cache reconciled removed_sources={removed}");
        }
    }

    pub fn snapshot(&self, source_identity: &str, now: Instant) -> Option<JwtJwksCacheSnapshot> {
        // A poisoned lock yields `None`, which callers already treat as an
        // unavailable key source and reject rather than admit.
        self.entries
            .read()
            .ok()?
            .get(source_identity)
            .map(|entry| JwtJwksCacheSnapshot {
                source: entry.source.clone(),
                state: entry.effective_state(now),
                active_keys: entry
                    .active_keys(now)
                    .into_iter()
                    .map(|active| active.key)
                    .collect(),
                compiled_keys: Arc::clone(&entry.compiled_keys),
                last_error: entry.last_error.clone(),
                last_failure_reason: entry.last_failure_reason,
                last_success_at: entry.last_success_at,
                last_refresh_started_wall: entry.last_refresh_started_wall,
                last_success_wall: entry.last_success_wall,
            })
    }

    pub(super) fn begin_refresh(&self, source: &JwtJwksSourceConfig, now: Instant) -> bool {
        if source.generation != 0
            && source.generation != JWT_JWKS_ACTIVE_GENERATION.load(Ordering::Acquire)
        {
            return false;
        }
        let Ok(mut entries) = self.entries.write() else {
            log::error!(
                "JWKS cache lock poisoned; skipping refresh source_id={}",
                source.source_identity
            );
            return false;
        };
        let Some(entry) = entries.get_mut(&source.source_identity) else {
            return false;
        };
        if entry.refresh_in_flight {
            return false;
        }
        entry.refresh_in_flight = true;
        entry.last_refresh_started_at = Some(now);
        entry.last_refresh_started_wall = Some(SystemTime::now());
        true
    }

    pub(super) fn complete_refresh_success(
        &self,
        source: &JwtJwksSourceConfig,
        now: Instant,
        keys: Vec<RuntimeJwtVerificationKey>,
    ) {
        if source.generation != 0
            && source.generation != JWT_JWKS_ACTIVE_GENERATION.load(Ordering::Acquire)
        {
            return;
        }
        let Ok(mut entries) = self.entries.write() else {
            log::error!(
                "JWKS cache lock poisoned; dropping refresh result source={}",
                source.source_identity
            );
            return;
        };
        let Some(entry) = entries.get_mut(&source.source_identity) else {
            return;
        };
        entry.refresh_in_flight = false;
        entry.last_refresh_completed_at = Some(now);
        entry.last_refresh_completed_wall = Some(SystemTime::now());
        entry.last_error = None;
        entry.last_failure_reason = None;
        entry.last_failure_at = None;
        entry.last_failure_wall = None;
        if keys.is_empty() {
            if entry.active_keys(now).is_empty() {
                entry.active_keys.clear();
                entry.compiled_keys = Arc::from([]);
                entry.state = JwtJwksCacheState::EmptyUnusable;
            } else {
                entry.state = JwtJwksCacheState::QuarantinedRetained;
                entry.prune_expired_keys(now);
                entry.last_failure_at = Some(now);
                entry.last_failure_wall = Some(SystemTime::now());
                entry.last_error =
                    Some("empty_jwks: replacement produced no usable keys".to_string());
                entry.last_failure_reason = Some(JwtJwksFetchFailureReason::MalformedDocument);
            }
            return;
        }
        let active_keys = entry.rollover_keys(keys, now);
        let compiled_keys = compile_jwks_keys(&active_keys, &source.allowed_algorithms);
        entry.active_keys = active_keys;
        entry.compiled_keys = compiled_keys;
        entry.last_success_at = Some(now);
        entry.last_success_wall = Some(SystemTime::now());
        entry.state = JwtJwksCacheState::Fresh;
    }

    pub(super) fn complete_refresh_failure(
        &self,
        source: &JwtJwksSourceConfig,
        now: Instant,
        failure: &JwtJwksFetchFailure,
    ) {
        if source.generation != 0
            && source.generation != JWT_JWKS_ACTIVE_GENERATION.load(Ordering::Acquire)
        {
            return;
        }
        let Ok(mut entries) = self.entries.write() else {
            log::error!(
                "JWKS cache lock poisoned; dropping refresh failure source={}",
                source.source_identity
            );
            return;
        };
        let Some(entry) = entries.get_mut(&source.source_identity) else {
            return;
        };
        entry.refresh_in_flight = false;
        entry.last_refresh_completed_at = Some(now);
        entry.last_refresh_completed_wall = Some(SystemTime::now());
        entry.last_failure_at = Some(now);
        entry.last_failure_wall = Some(SystemTime::now());
        entry.last_error = Some(failure.to_string());
        entry.last_failure_reason = Some(failure.reason);
        if entry.active_keys(now).is_empty() {
            entry.state = JwtJwksCacheState::EmptyUnusable;
        } else {
            entry.state = JwtJwksCacheState::RefreshFailedRetained;
        }
    }

    pub(super) fn schedule_on_demand_refresh(
        &self,
        source_identity: &str,
        now: Instant,
    ) -> Option<JwtJwksSourceConfig> {
        // A poisoned lock means no on-demand refresh is scheduled; the periodic
        // refresh remains the recovery path.
        let mut entries = self.entries.write().ok()?;
        let entry = entries.get_mut(source_identity)?;
        if entry.refresh_in_flight {
            return None;
        }
        if let Some(next_allowed) = entry.next_on_demand_refresh_at
            && now < next_allowed
        {
            return None;
        }
        entry.refresh_in_flight = true;
        entry.last_refresh_started_at = Some(now);
        entry.last_refresh_started_wall = Some(SystemTime::now());
        entry.next_on_demand_refresh_at = Some(now + entry.source.on_demand_refresh_cooldown());
        Some(entry.source.clone())
    }

    #[doc(hidden)]
    pub fn upsert(&self, source_identity: &str, entry: JwtJwksCacheEntry) {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .insert(source_identity.to_string(), entry);
    }

    pub(super) fn remove(&self, source_identity: &str) {
        self.entries
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .remove(source_identity);
    }
}

fn new_jwks_cache_entry(source: JwtJwksSourceConfig) -> JwtJwksCacheEntry {
    JwtJwksCacheEntry {
        source,
        state: JwtJwksCacheState::NeverFetched,
        active_keys: Vec::new(),
        compiled_keys: Arc::from([]),
        refresh_in_flight: false,
        last_refresh_started_at: None,
        last_refresh_started_wall: None,
        last_refresh_completed_at: None,
        last_refresh_completed_wall: None,
        last_success_at: None,
        last_success_wall: None,
        last_failure_at: None,
        last_failure_wall: None,
        last_error: None,
        last_failure_reason: None,
        next_on_demand_refresh_at: None,
    }
}

pub fn jwt_jwks_metrics_sink() -> &'static RwLock<Weak<Metrics>> {
    JWT_JWKS_METRICS_SINK.get_or_init(|| RwLock::new(Weak::new()))
}

pub fn current_jwt_jwks_metrics() -> Option<Arc<Metrics>> {
    jwt_jwks_metrics_sink()
        .read()
        .ok()
        .and_then(|metrics| metrics.upgrade())
}

impl JwtJwksCacheEntry {
    pub fn active_keys(&self, now: Instant) -> Vec<JwtJwksActiveKey> {
        self.active_keys
            .iter()
            .filter(|active| active.retained_until.is_none_or(|until| now <= until))
            .cloned()
            .collect()
    }

    pub(super) fn prune_expired_keys(&mut self, now: Instant) {
        self.active_keys
            .retain(|active| active.retained_until.is_none_or(|until| now <= until));
        self.compiled_keys = Arc::from(
            self.compiled_keys
                .iter()
                .filter(|key| key.is_valid_at(now))
                .cloned()
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        );
    }

    pub(super) fn rollover_keys(
        &self,
        new_keys: Vec<RuntimeJwtVerificationKey>,
        now: Instant,
    ) -> Vec<JwtJwksActiveKey> {
        let overlap_until = now + self.source.stale_if_error;
        let mut merged = new_keys
            .into_iter()
            .map(|key| JwtJwksActiveKey {
                key,
                retained_until: None,
            })
            .collect::<Vec<_>>();

        for existing in self.active_keys(now) {
            if merged
                .iter()
                .any(|candidate| jwt_verification_keys_equivalent(&candidate.key, &existing.key))
            {
                continue;
            }
            let existing_kid = static_key_metadata(&existing.key)
                .ok()
                .and_then(|metadata| metadata.kid);
            let same_kid_replaced = existing_kid.as_deref().is_some_and(|kid| {
                merged.iter().any(|candidate| {
                    static_key_metadata(&candidate.key)
                        .ok()
                        .and_then(|metadata| metadata.kid)
                        .as_deref()
                        == Some(kid)
                })
            });
            if same_kid_replaced {
                continue;
            }
            merged.push(JwtJwksActiveKey {
                key: existing.key,
                retained_until: Some(overlap_until),
            });
        }
        merged
    }

    pub fn effective_state(&self, now: Instant) -> JwtJwksCacheState {
        if self.active_keys(now).is_empty() {
            return match self.state {
                JwtJwksCacheState::NeverFetched => JwtJwksCacheState::NeverFetched,
                _ => JwtJwksCacheState::EmptyUnusable,
            };
        }
        let Some(last_success_at) = self.last_success_at else {
            return self.state;
        };
        let age = now.saturating_duration_since(last_success_at);
        if age <= self.source.cache_ttl {
            return match self.state {
                JwtJwksCacheState::RefreshFailedRetained => {
                    JwtJwksCacheState::RefreshFailedRetained
                }
                JwtJwksCacheState::QuarantinedRetained => JwtJwksCacheState::QuarantinedRetained,
                _ => JwtJwksCacheState::Fresh,
            };
        }
        if age
            <= self
                .source
                .cache_ttl
                .saturating_add(self.source.stale_if_error)
        {
            return match self.state {
                JwtJwksCacheState::RefreshFailedRetained => {
                    JwtJwksCacheState::RefreshFailedRetained
                }
                JwtJwksCacheState::QuarantinedRetained => JwtJwksCacheState::QuarantinedRetained,
                _ => JwtJwksCacheState::Stale,
            };
        }
        JwtJwksCacheState::EmptyUnusable
    }
}
pub fn prime_jwks_cache_for_test(
    source_identity: &str,
    stale: bool,
    keys: Vec<RuntimeJwtVerificationKey>,
) {
    let cache_key = jwks_test_cache_key(source_identity);
    let source = JwtJwksSourceConfig {
        generation: 0,
        source_identity: cache_key.clone(),
        jwks_url: source_identity.to_string(),
        allowed_algorithms: vec![JwtAlgorithm::Rs256, JwtAlgorithm::Es256],
        refresh_interval: Duration::from_secs(60),
        request_timeout: Duration::from_secs(5),
        cache_ttl: Duration::from_secs(60),
        stale_if_error: Duration::from_secs(60),
        startup_behavior: JwksStartupBehavior::AllowDegraded,
    };
    let active_keys = keys
        .into_iter()
        .map(|key| JwtJwksActiveKey {
            key,
            retained_until: None,
        })
        .collect::<Vec<_>>();
    let compiled_keys = compile_jwks_keys(&active_keys, &source.allowed_algorithms);
    JwtJwksSharedCache::shared().upsert(
        &cache_key,
        JwtJwksCacheEntry {
            source,
            state: if stale {
                JwtJwksCacheState::Stale
            } else {
                JwtJwksCacheState::Fresh
            },
            active_keys,
            compiled_keys,
            refresh_in_flight: false,
            last_refresh_started_at: None,
            last_refresh_started_wall: None,
            last_refresh_completed_at: None,
            last_refresh_completed_wall: None,
            last_success_at: Some(Instant::now()),
            last_success_wall: Some(SystemTime::now()),
            last_failure_at: None,
            last_failure_wall: None,
            last_error: None,
            last_failure_reason: None,
            next_on_demand_refresh_at: None,
        },
    );
}

pub fn mark_jwks_source_unavailable_for_test(source_identity: &str) {
    let cache_key = jwks_test_cache_key(source_identity);
    let source = JwtJwksSourceConfig {
        generation: 0,
        source_identity: cache_key.clone(),
        jwks_url: source_identity.to_string(),
        allowed_algorithms: vec![JwtAlgorithm::Rs256, JwtAlgorithm::Es256],
        refresh_interval: Duration::from_secs(60),
        request_timeout: Duration::from_secs(5),
        cache_ttl: Duration::from_secs(60),
        stale_if_error: Duration::from_secs(60),
        startup_behavior: JwksStartupBehavior::AllowDegraded,
    };
    JwtJwksSharedCache::shared().upsert(
        &cache_key,
        JwtJwksCacheEntry {
            source,
            state: JwtJwksCacheState::NeverFetched,
            active_keys: Vec::new(),
            compiled_keys: Arc::from([]),
            refresh_in_flight: false,
            last_refresh_started_at: None,
            last_refresh_started_wall: None,
            last_refresh_completed_at: None,
            last_refresh_completed_wall: None,
            last_success_at: None,
            last_success_wall: None,
            last_failure_at: Some(Instant::now()),
            last_failure_wall: Some(SystemTime::now()),
            last_error: Some("request_failed: scripted unavailable jwks source".to_string()),
            last_failure_reason: Some(JwtJwksFetchFailureReason::RequestFailed),
            next_on_demand_refresh_at: None,
        },
    );
}

pub fn mark_jwks_source_invalid_for_test(source_identity: &str) {
    let cache_key = jwks_test_cache_key(source_identity);
    let source = JwtJwksSourceConfig {
        generation: 0,
        source_identity: cache_key.clone(),
        jwks_url: source_identity.to_string(),
        allowed_algorithms: vec![JwtAlgorithm::Rs256, JwtAlgorithm::Es256],
        refresh_interval: Duration::from_secs(60),
        request_timeout: Duration::from_secs(5),
        cache_ttl: Duration::from_secs(60),
        stale_if_error: Duration::from_secs(60),
        startup_behavior: JwksStartupBehavior::AllowDegraded,
    };
    JwtJwksSharedCache::shared().upsert(
        &cache_key,
        JwtJwksCacheEntry {
            source,
            state: JwtJwksCacheState::EmptyUnusable,
            active_keys: Vec::new(),
            compiled_keys: Arc::from([]),
            refresh_in_flight: false,
            last_refresh_started_at: None,
            last_refresh_started_wall: None,
            last_refresh_completed_at: None,
            last_refresh_completed_wall: None,
            last_success_at: None,
            last_success_wall: None,
            last_failure_at: Some(Instant::now()),
            last_failure_wall: Some(SystemTime::now()),
            last_error: Some("malformed_document: scripted invalid jwks source".to_string()),
            last_failure_reason: Some(JwtJwksFetchFailureReason::MalformedDocument),
            next_on_demand_refresh_at: None,
        },
    );
}

pub fn clear_jwks_cache_for_test(source_identity: &str) {
    JwtJwksSharedCache::shared().remove(&jwks_test_cache_key(source_identity));
}

pub fn jwks_source_identity_for_test(jwks_url: &str) -> String {
    jwt_jwks_source_identity(jwks_url, &[])
}

fn jwks_test_cache_key(source_identity: &str) -> String {
    if source_identity.starts_with("https://") {
        jwks_source_identity_for_test(source_identity)
    } else {
        source_identity.to_string()
    }
}

pub fn runtime_jwks_source_identity(jwt: &RuntimeJwtAuth) -> Option<String> {
    JwtJwksSourceConfig::from_jwt(jwt).map(|source| source.source_identity)
}

pub fn jwt_jwks_source_identity(jwks_url: &str, allowed_algorithms: &[JwtAlgorithm]) -> String {
    let _ = allowed_algorithms;
    let digest = Sha256::digest(jwks_url.as_bytes());
    format!("jwks:{}", hex::encode(&digest[..12]))
}

pub fn jwt_jwks_public_endpoint(jwks_url: &str) -> String {
    let base = jwks_url.split(['?', '#']).next().unwrap_or_default();
    let Ok(uri) = base.parse::<http::Uri>() else {
        return "<invalid-jwks-endpoint>".to_string();
    };
    let (Some(scheme), Some(authority)) = (uri.scheme_str(), uri.authority()) else {
        return "<invalid-jwks-endpoint>".to_string();
    };
    let host = authority.host();
    if host.is_empty() {
        return "<invalid-jwks-endpoint>".to_string();
    }

    let host = if host.starts_with('[') || !host.contains(':') {
        host.to_string()
    } else {
        format!("[{host}]")
    };
    let port = authority
        .port_u16()
        .map(|port| format!(":{port}"))
        .unwrap_or_default();
    format!("{scheme}://{host}{port}{}", uri.path())
}

#[cfg(test)]
mod endpoint_tests {
    use std::time::Duration;

    use super::jwt_jwks_public_endpoint;

    #[test]
    fn public_endpoint_removes_user_info_query_and_fragment() {
        assert_eq!(
            jwt_jwks_public_endpoint("https://user:secret@issuer.example/keys?token=value#frag"),
            "https://issuer.example/keys"
        );
    }

    #[test]
    fn public_endpoint_preserves_ipv6_host_and_port() {
        assert_eq!(
            jwt_jwks_public_endpoint("https://[2001:db8::1]:8443/keys?token=value"),
            "https://[2001:db8::1]:8443/keys"
        );
    }

    #[test]
    fn public_endpoint_uses_safe_placeholder_for_invalid_urls() {
        assert_eq!(
            jwt_jwks_public_endpoint("https://user:secret@bad host/keys?token=value"),
            "<invalid-jwks-endpoint>"
        );
    }

    #[test]
    fn source_debug_uses_the_sanitized_public_endpoint() {
        let source = super::JwtJwksSourceConfig {
            generation: 0,
            source_identity: "jwks:test-source".to_string(),
            jwks_url: "https://user:debug-password-sentinel@issuer.example/keys?token=value#frag"
                .to_string(),
            allowed_algorithms: Vec::new(),
            refresh_interval: Duration::from_secs(60),
            request_timeout: Duration::from_secs(5),
            cache_ttl: Duration::from_secs(300),
            stale_if_error: Duration::from_secs(60),
            startup_behavior: impulse_config::config::JwksStartupBehavior::AllowDegraded,
        };

        let debug = format!("{source:?}");
        assert!(debug.contains("https://issuer.example/keys"));
        assert!(!debug.contains("debug-password-sentinel"));
        assert!(!debug.contains("token=value"));
    }
}

pub(super) fn merge_jwks_source_config(
    existing: &mut JwtJwksSourceConfig,
    incoming: &JwtJwksSourceConfig,
) {
    if incoming.generation != 0 {
        existing.generation = incoming.generation;
    }
    let mut merged_algorithms = existing.allowed_algorithms.clone();
    for algorithm in &incoming.allowed_algorithms {
        if !merged_algorithms.contains(algorithm) {
            merged_algorithms.push(*algorithm);
        }
    }
    merged_algorithms.sort_by_key(|algorithm| jwt_algorithm_name(*algorithm));
    existing.allowed_algorithms = merged_algorithms;
    existing.refresh_interval = existing.refresh_interval.min(incoming.refresh_interval);
    existing.request_timeout = existing.request_timeout.max(incoming.request_timeout);
    existing.cache_ttl = existing.cache_ttl.min(incoming.cache_ttl);
    existing.stale_if_error = existing.stale_if_error.max(incoming.stale_if_error);
    existing.startup_behavior = match (&existing.startup_behavior, &incoming.startup_behavior) {
        (JwksStartupBehavior::RequireReady, _) | (_, JwksStartupBehavior::RequireReady) => {
            JwksStartupBehavior::RequireReady
        }
        _ => JwksStartupBehavior::AllowDegraded,
    };
}

pub fn merge_jwks_source_configs(
    configs: impl IntoIterator<Item = JwtJwksSourceConfig>,
) -> Vec<JwtJwksSourceConfig> {
    let mut sources = HashMap::<String, JwtJwksSourceConfig>::new();
    for source in configs {
        sources
            .entry(source.source_identity.clone())
            .and_modify(|existing| merge_jwks_source_config(existing, &source))
            .or_insert(source);
    }
    let mut sources = sources.into_values().collect::<Vec<_>>();
    sources.sort_by(|left, right| left.source_identity.cmp(&right.source_identity));
    sources
}
pub fn jwt_jwks_cache_state_name(state: JwtJwksCacheState) -> &'static str {
    match state {
        JwtJwksCacheState::NeverFetched => "never_fetched",
        JwtJwksCacheState::Fresh => "fresh",
        JwtJwksCacheState::Stale => "stale",
        JwtJwksCacheState::RefreshFailedRetained => "refresh_failed_retained",
        JwtJwksCacheState::QuarantinedRetained => "quarantined_retained",
        JwtJwksCacheState::EmptyUnusable => "empty_unusable",
    }
}

pub fn jwt_jwks_cache_state_usable(state: JwtJwksCacheState) -> bool {
    matches!(
        state,
        JwtJwksCacheState::Fresh
            | JwtJwksCacheState::Stale
            | JwtJwksCacheState::RefreshFailedRetained
            | JwtJwksCacheState::QuarantinedRetained
    )
}

pub fn jwt_jwks_cache_stale_window_expired(snapshot: &JwtJwksCacheSnapshot) -> bool {
    matches!(snapshot.state, JwtJwksCacheState::EmptyUnusable) && snapshot.last_success_at.is_some()
}

#[derive(Debug, Clone)]
pub struct JwtJwksRuntimeSnapshot {
    pub source_id: String,
    pub allowed_algorithms: Vec<String>,
    pub startup_behavior: &'static str,
    pub state: &'static str,
    pub active_key_count: usize,
    pub age_seconds: Option<u64>,
    pub last_refresh_attempt_unix_seconds: Option<u64>,
    pub last_refresh_success_unix_seconds: Option<u64>,
    pub last_failure_reason: Option<String>,
    pub last_error: Option<String>,
}

pub fn snapshot_jwks_sources(
    sources: impl IntoIterator<Item = JwtJwksSourceConfig>,
) -> Vec<JwtJwksRuntimeSnapshot> {
    let now = Instant::now();
    let mut snapshots = sources
        .into_iter()
        .map(|source| {
            let entry = JwtJwksSharedCache::shared().snapshot(&source.source_identity, now);
            let state = entry
                .as_ref()
                .map(|entry| jwt_jwks_cache_state_name(entry.state))
                .unwrap_or("never_fetched");
            let active_key_count = entry
                .as_ref()
                .map(|entry| entry.active_keys.len())
                .unwrap_or_default();
            let age_seconds = entry.as_ref().and_then(|entry| {
                entry
                    .last_success_wall
                    .and_then(system_time_to_unix_seconds)
                    .and_then(|last_success| {
                        system_time_to_unix_seconds(SystemTime::now())
                            .map(|now| now.saturating_sub(last_success))
                    })
            });
            JwtJwksRuntimeSnapshot {
                source_id: source.source_identity.clone(),
                allowed_algorithms: source
                    .allowed_algorithms
                    .iter()
                    .map(|algorithm| jwt_algorithm_name(*algorithm).to_string())
                    .collect(),
                startup_behavior: match source.startup_behavior {
                    JwksStartupBehavior::RequireReady => "require_ready",
                    JwksStartupBehavior::AllowDegraded => "allow_degraded",
                },
                state,
                active_key_count,
                age_seconds,
                last_refresh_attempt_unix_seconds: entry
                    .as_ref()
                    .and_then(|entry| entry.last_refresh_started_wall)
                    .and_then(system_time_to_unix_seconds),
                last_refresh_success_unix_seconds: entry
                    .as_ref()
                    .and_then(|entry| entry.last_success_wall)
                    .and_then(system_time_to_unix_seconds),
                last_failure_reason: entry
                    .as_ref()
                    .and_then(|entry| entry.last_failure_reason)
                    .map(|reason| reason.as_str().to_string()),
                last_error: entry.as_ref().and_then(|entry| entry.last_error.clone()),
            }
        })
        .collect::<Vec<_>>();
    snapshots.sort_by(|left, right| left.source_id.cmp(&right.source_id));
    snapshots
}

fn system_time_to_unix_seconds(time: SystemTime) -> Option<u64> {
    time.duration_since(UNIX_EPOCH)
        .ok()
        .map(|duration| duration.as_secs())
}
