use std::{
    collections::VecDeque,
    sync::{Arc, RwLock},
    time::Duration,
};

use impulse_config::runtime::RuntimeConfig;
use impulse_errors::ProxyError;
use log::{info, warn};

#[cfg(feature = "response-cache")]
use crate::runtime::cache::{BoundedPingoraMemoryCache, RuntimeCacheStorage};
use crate::runtime::{
    activation::{GenerationChangeEvent, GenerationHistoryEntry},
    generation::{RuntimeGenerationView, StartupOwnedRuntimeState},
    policy::RuntimeLifecycleState,
    shared_state::SharedRuntimeState,
};

pub type RuntimeBundle =
    impulse_runtime::RuntimeBundle<StartupOwnedRuntimeState, RuntimeConfig, SharedRuntimeState>;

pub type ActiveRuntimeGeneration = impulse_runtime::ActiveRuntimeGeneration<
    StartupOwnedRuntimeState,
    RuntimeConfig,
    SharedRuntimeState,
>;

const MAX_ARCHIVED_RUNTIME_GENERATIONS: usize = 8;
const MAX_GENERATION_HISTORY_ENTRIES: usize = 32;
const MAX_GENERATION_CHANGE_EVENTS: usize = 64;

/// Runtime-owned lifecycle status for retained generations.
///
/// This is intentionally narrower than the control-plane activation contract.
/// It answers one ownership question only: how the runtime handle currently
/// classifies a retained generation for rollback/history purposes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum RuntimeGenerationRecordStatus {
    Active,
    Previous,
    FailedPrepare,
    RolledBack,
    Superseded,
}

impl RuntimeGenerationRecordStatus {
    #[must_use]
    pub fn is_rollback_candidate(self) -> bool {
        matches!(self, Self::Previous | Self::RolledBack | Self::Superseded)
    }

    #[must_use]
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Active => "active",
            Self::Previous => "previous",
            Self::FailedPrepare => "failed_prepare",
            Self::RolledBack => "rolled_back",
            Self::Superseded => "superseded",
        }
    }
}

/// Retained runtime generation metadata owned by [`RuntimeBundleHandle`].
#[derive(Clone)]
pub struct RuntimeGenerationRecord {
    generation: u64,
    status: RuntimeGenerationRecordStatus,
    bundle: Option<Arc<RuntimeBundle>>,
    note: Option<String>,
}

impl RuntimeGenerationRecord {
    fn active(bundle: Arc<RuntimeBundle>) -> Self {
        Self {
            generation: bundle.generation,
            status: RuntimeGenerationRecordStatus::Active,
            bundle: Some(bundle),
            note: None,
        }
    }

    fn archived(
        generation: u64,
        status: RuntimeGenerationRecordStatus,
        bundle: Option<Arc<RuntimeBundle>>,
        note: Option<String>,
    ) -> Self {
        Self {
            generation,
            status,
            bundle,
            note,
        }
    }

    #[must_use]
    pub fn generation(&self) -> u64 {
        self.generation
    }

    #[must_use]
    pub fn status(&self) -> RuntimeGenerationRecordStatus {
        self.status
    }

    #[must_use]
    pub fn bundle(&self) -> Option<&Arc<RuntimeBundle>> {
        self.bundle.as_ref()
    }

    #[must_use]
    pub fn note(&self) -> Option<&str> {
        self.note.as_deref()
    }

    #[must_use]
    pub fn has_bundle(&self) -> bool {
        self.bundle.is_some()
    }
}

/// Atomic handle for publishing and reading the active runtime generation.
///
/// Ownership of reload lifecycle transitions stays here. Callers that only need
/// runtime data should prefer [`Self::current_view`] or [`Self::with_current_view`].
#[derive(Clone)]
pub struct RuntimeBundleHandle {
    inner: Arc<RwLock<Arc<RuntimeBundle>>>,
    #[cfg(feature = "response-cache")]
    response_cache: RuntimeCacheStorage,
    history: Arc<RwLock<VecDeque<RuntimeGenerationRecord>>>,
    generation_history: Arc<RwLock<VecDeque<GenerationHistoryEntry>>>,
    generation_events: Arc<RwLock<VecDeque<GenerationChangeEvent>>>,
    lifecycle: Arc<RuntimeLifecycleState>,
}

impl RuntimeBundleHandle {
    pub fn new(bundle: RuntimeBundle) -> Self {
        // The handle is constructed only once the first generation has been built
        // and is about to be published, so the process is `Running` from the
        // handle's perspective. Drain/shutdown transitions move it forward from
        // here (see `begin_drain`/`begin_shutdown`).
        let lifecycle = RuntimeLifecycleState::new();
        let _ = lifecycle.mark_running();
        let bundle = Arc::new(bundle);
        let inner = Arc::new(RwLock::new(Arc::clone(&bundle)));
        #[cfg(feature = "response-cache")]
        let response_cache = RuntimeCacheStorage::new(&bundle.runtime_config, Arc::clone(&inner));
        bundle
            .shared_state
            .generation_state()
            .generation_tasks
            .activate();
        bundle
            .shared_state
            .shared_services()
            .process_tasks
            .activate();
        let handle = Self {
            inner,
            #[cfg(feature = "response-cache")]
            response_cache,
            history: Arc::new(RwLock::new(VecDeque::new())),
            generation_history: Arc::new(RwLock::new(VecDeque::new())),
            generation_events: Arc::new(RwLock::new(VecDeque::new())),
            lifecycle: Arc::new(lifecycle),
        };
        handle.sync_runtime_observability_metrics();
        info!(
            "runtime generation initialized: generation={} upstream_lb_policies={}",
            handle.current_generation(),
            summarize_upstream_lb_policies(handle.current().as_ref())
        );
        handle
    }

    #[cfg(feature = "response-cache")]
    pub(crate) fn response_cache(&self) -> Option<&'static BoundedPingoraMemoryCache> {
        self.response_cache.cache()
    }

    #[cfg(all(test, feature = "response-cache"))]
    pub(crate) fn current_with_response_cache_namespace(&self) -> (Arc<RuntimeBundle>, u64) {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let namespace = guard
            .shared_state
            .generation_state()
            .plugin_plans
            .response_cache_namespace();
        (Arc::clone(&guard), namespace)
    }

    /// The shared process lifecycle state machine (Phase 6). All clones of this
    /// handle observe the same phase.
    pub fn lifecycle(&self) -> &RuntimeLifecycleState {
        &self.lifecycle
    }

    /// Return the active generation's bundle.
    ///
    /// # Poisoning policy (Phase 5)
    ///
    /// This is on the hot poll path and cannot return an error to its callers, so
    /// it must not panic on a poisoned lock. Read-lock poisoning is recovered from
    /// rather than propagated, which is safe here by construction:
    ///
    /// - The only writer is [`Self::replace`], whose critical section is a single
    ///   `mem::replace` of an `Arc<RuntimeBundle>` — it runs no fallible or
    ///   panic-prone code while holding the write guard, so a panic *inside* the
    ///   critical section cannot occur.
    /// - A poisoned guard still references a fully-constructed, immutable
    ///   `Arc<RuntimeBundle>`; recovering it yields the last consistently-published
    ///   generation. There is no torn or partially-written state to observe.
    ///
    /// Recovering therefore preserves liveness (the data plane keeps serving the
    /// active generation) without masking a real corruption risk.
    pub fn current(&self) -> Arc<RuntimeBundle> {
        let guard = self
            .inner
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        Arc::clone(&guard)
    }

    /// Test-only: deliberately poison the internal lock so poison-recovery paths
    /// can be exercised. Poisoning leaves the stored `Arc<RuntimeBundle>` intact.
    #[cfg(test)]
    pub fn poison_for_test(&self) {
        let inner = Arc::clone(&self.inner);
        // Panic while holding the write guard, in a thread whose unwind we catch,
        // so the process survives but the lock is marked poisoned.
        let _ = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _guard = inner.write().expect("lock not yet poisoned");
            panic!("intentional poison for test");
        }));
    }

    pub fn current_view(&self) -> ActiveRuntimeGeneration {
        ActiveRuntimeGeneration::new(self.current())
    }

    pub fn current_generation(&self) -> u64 {
        self.current_view().generation()
    }

    pub fn retire_background_tasks(&self, timeout: Duration) {
        let current = self.current();
        current
            .shared_state
            .generation_state()
            .generation_tasks
            .drain(timeout);
        current
            .shared_state
            .shared_services()
            .process_tasks
            .drain(timeout);
    }

    pub fn with_current_generation<R>(&self, f: impl FnOnce(ActiveRuntimeGeneration) -> R) -> R {
        f(self.current_view())
    }

    pub fn with_current_view<R>(&self, f: impl FnOnce(RuntimeGenerationView<'_>) -> R) -> R {
        self.with_current_generation(|current| f(current.view()))
    }

    /// Snapshot the active and retained generations known to the runtime.
    ///
    /// The first entry is always the live active generation. Archived entries are
    /// ordered newest-first behind it and capped in memory.
    pub fn generation_history(&self) -> Vec<RuntimeGenerationRecord> {
        let active = RuntimeGenerationRecord::active(self.current());
        let archived = self
            .history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect::<Vec<_>>();
        let mut history = Vec::with_capacity(archived.len() + 1);
        history.push(active);
        history.extend(archived);
        history
    }

    /// Return a retained rollback candidate by generation, if still available.
    pub fn rollback_candidate(&self, generation: u64) -> Option<Arc<RuntimeBundle>> {
        let current = self.current();
        if current.generation == generation {
            return Some(current);
        }

        self.history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|entry| entry.generation == generation && entry.status.is_rollback_candidate())
            .and_then(|entry| entry.bundle.clone())
    }

    pub fn generation_record(&self, generation: u64) -> Option<RuntimeGenerationRecord> {
        let current = self.current();
        if current.generation == generation {
            return Some(RuntimeGenerationRecord::active(current));
        }

        self.history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .find(|entry| entry.generation == generation)
            .cloned()
    }

    pub fn generation_change_history(&self) -> Vec<GenerationHistoryEntry> {
        self.generation_history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    pub fn generation_change_events(&self) -> Vec<GenerationChangeEvent> {
        self.generation_events
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .iter()
            .cloned()
            .collect()
    }

    pub(crate) fn record_generation_history_entry(&self, entry: GenerationHistoryEntry) {
        {
            let mut history = self
                .generation_history
                .write()
                .unwrap_or_else(std::sync::PoisonError::into_inner);
            history.push_front(entry);
            trim_bounded_history(&mut history, MAX_GENERATION_HISTORY_ENTRIES);
        }
        self.sync_runtime_observability_metrics();
    }

    pub(crate) fn record_generation_change_event(&self, event: GenerationChangeEvent) {
        let mut events = self
            .generation_events
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        events.push_front(event);
        trim_bounded_history(&mut events, MAX_GENERATION_CHANGE_EVENTS);
    }

    pub(crate) fn record_failed_prepare(&self, generation: u64, note: impl Into<String>) {
        let mut history = self
            .history
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        history.retain(|entry| entry.generation != generation);
        history.push_front(RuntimeGenerationRecord::archived(
            generation,
            RuntimeGenerationRecordStatus::FailedPrepare,
            None,
            Some(note.into()),
        ));
        trim_runtime_generation_history(&mut history);
    }

    /// Atomically install `bundle` as the active generation, returning its
    /// generation number.
    ///
    /// # Ownership boundary (Phase 3)
    ///
    /// The swap replaces the whole [`RuntimeBundle`] pointer. By ownership class
    /// (see [`crate::runtime::policy::OwnedRuntimeState`]):
    ///
    /// - **Generation-owned** ([`crate::runtime::generation::RuntimeGenerationState`]): fully replaced. The
    ///   old generation's state is retired below.
    /// - **Startup-owned** ([`StartupOwnedRuntimeState`]): the caller
    ///   (`build_runtime_reload_plan`) carries the current values forward, and the
    ///   reload validator has already rejected any startup-owned change as
    ///   restart-required, so the swap must not observe a change here.
    /// - **Process-shared** ([`crate::runtime::generation::RuntimeSharedServices`]): logically one instance
    ///   per process; in the current implementation the reload rebuilds it (see
    ///   the note on `crate::runtime::generation::RuntimeSharedServices`).
    ///
    /// The active generation is only mutated at the single `mem::replace`; every
    /// failure path before it leaves the running generation intact.
    ///
    /// # Lifecycle gate (Phase 6)
    ///
    /// A reload commit is only legal while the process is `Running`. If a drain or
    /// shutdown has begun, the swap is rejected before touching the active
    /// generation, so a reload cannot race a shutdown into ambiguous state.
    #[cfg(test)]
    pub(crate) fn replace(&self, bundle: RuntimeBundle) -> Result<u64, ProxyError> {
        self.replace_with_archive_status(bundle, RuntimeGenerationRecordStatus::Previous, None)
    }

    pub(crate) fn replace_with_archive_status(
        &self,
        bundle: RuntimeBundle,
        previous_status: RuntimeGenerationRecordStatus,
        expected_generation: Option<u64>,
    ) -> Result<u64, ProxyError> {
        let generation = bundle.generation;
        let next_tasks = Arc::clone(&bundle.shared_state.generation_state().generation_tasks);

        if let Some(rejection) = self.lifecycle.check_reload_allowed().rejection() {
            next_tasks.cancel();
            warn!(
                "runtime reload commit rejected in lifecycle phase {:?}: refusing to install generation {}",
                self.lifecycle.phase(),
                generation
            );
            return Err(ProxyError::Transport(rejection.to_string()));
        }

        let previous = {
            // Poisoning cannot actually occur (the critical section runs no
            // panic-prone code — see `current()`), but the reload path can safely
            // return an error, so fail closed here rather than recover: abort the
            // staged generation's tasks and leave the active generation intact.
            let mut guard = match self.inner.write() {
                Ok(guard) => guard,
                Err(_) => {
                    next_tasks.cancel();
                    return Err(ProxyError::Transport(
                        "runtime bundle lock poisoned".to_string(),
                    ));
                }
            };
            let previous_generation = guard.generation;
            if let Some(expected_generation) = expected_generation
                && previous_generation != expected_generation
            {
                next_tasks.cancel();
                return Err(ProxyError::Transport(format!(
                    "runtime generation conflict: expected active generation {}, found {}",
                    expected_generation, previous_generation
                )));
            }
            #[cfg(feature = "response-cache")]
            if crate::runtime::cache::response_cache_namespaces_compatible(
                &guard.runtime_config,
                &bundle.runtime_config,
            ) {
                bundle
                    .shared_state
                    .generation_state()
                    .plugin_plans
                    .inherit_response_cache_namespace(
                        guard
                            .shared_state
                            .generation_state()
                            .plugin_plans
                            .response_cache_namespace(),
                    );
            }
            // --- old-generation teardown boundary: BEGIN ---
            // The previous bundle's generation-owned state is now unreachable to
            // new readers; existing readers keep their clone until it drains.
            let previous = std::mem::replace(&mut *guard, Arc::new(bundle));
            next_tasks.activate();
            previous
        };
        // Retire only the previous generation's generation-owned background tasks.
        // Startup-owned and process-shared resources are not torn down here.
        self.archive_previous_generation(previous.clone(), previous_status);
        previous
            .shared_state
            .generation_state()
            .generation_tasks
            .drain(Duration::from_secs(5));
        // --- old-generation teardown boundary: END ---
        info!(
            "runtime generation swap committed: {} -> {} (lifecycle phase {:?})",
            previous.generation,
            generation,
            self.lifecycle.phase()
        );
        info!(
            "runtime generation {} upstream_lb_policies={}",
            generation,
            summarize_upstream_lb_policies(self.current().as_ref())
        );
        self.sync_runtime_observability_metrics();
        Ok(generation)
    }

    fn sync_runtime_observability_metrics(&self) {
        let current = self.current();
        let history_depth = self
            .generation_history
            .read()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .len();
        let metrics = &current.shared_state.shared_services().metrics;
        let generation_state = current.shared_state.generation_state();
        #[cfg(feature = "quota")]
        let quota_policy_names = generation_state
            .plugin_plans
            .quota()
            .into_iter()
            .flat_map(|quota| quota.runtime().policies.iter())
            .map(|policy| policy.name.as_str());
        #[cfg(not(feature = "quota"))]
        let quota_policy_names = std::iter::empty::<&str>();
        metrics
            .runtime_observations()
            .reconcile_runtime_metric_labels(
                generation_state.identities.upstream_names(),
                generation_state
                    .backend_endpoints
                    .keys()
                    .map(String::as_str),
                generation_state
                    .listener_runtime_configs
                    .keys()
                    .map(String::as_str),
                quota_policy_names,
            );
        metrics
            .runtime_observations()
            .set_runtime_active_generation(current.generation);
        metrics
            .runtime_observations()
            .set_runtime_history_depth(history_depth);
        #[cfg(any(
            feature = "connection-rate-limit",
            feature = "api-key-auth",
            feature = "jwt-auth",
            feature = "external-auth",
            feature = "scoped-rate-limit",
            feature = "quota",
            feature = "response-cache",
            feature = "response-compression"
        ))]
        {
            for &kind in impulse_plugins::compiled_plugin_catalog().available_kinds() {
                metrics
                    .plugin_observations()
                    .set_active_count(kind, generation_state.plugin_plans.active_count(kind));
            }
        }
    }

    fn archive_previous_generation(
        &self,
        previous: Arc<RuntimeBundle>,
        status: RuntimeGenerationRecordStatus,
    ) {
        let mut history = self
            .history
            .write()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        for entry in history.iter_mut() {
            if entry.status == RuntimeGenerationRecordStatus::Previous {
                entry.status = RuntimeGenerationRecordStatus::Superseded;
            }
        }
        history.retain(|entry| entry.generation != previous.generation);
        history.push_front(RuntimeGenerationRecord::archived(
            previous.generation,
            status,
            Some(previous),
            None,
        ));
        trim_runtime_generation_history(&mut history);
    }
}

fn summarize_upstream_lb_policies(bundle: &RuntimeBundle) -> String {
    let mut upstreams = bundle
        .runtime_config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            format!(
                "{}:{}",
                name,
                upstream.load_balancing.strategy.canonical_name()
            )
        })
        .collect::<Vec<_>>();
    upstreams.sort_unstable();
    upstreams.join(" | ")
}

fn trim_runtime_generation_history(history: &mut VecDeque<RuntimeGenerationRecord>) {
    while history.len() > MAX_ARCHIVED_RUNTIME_GENERATIONS {
        history.pop_back();
    }
}

fn trim_bounded_history<T>(history: &mut VecDeque<T>, max_len: usize) {
    while history.len() > max_len {
        history.pop_back();
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        future,
        path::Path,
        sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        },
        time::Duration,
    };

    use impulse_config::{
        config::{
            ApiKeyAuth, Backend, ClientAuth, Config as ImpulseConfigConfig, ExternalAuth,
            ExternalAuthRequestHeader, Listen, LoadBalancing, Log, LogFile, LogFormat,
            Observability, Performance, Resilience, RouteMatch, Security, Tls, Upstream,
            UpstreamTls,
        },
        runtime::RuntimeConfig,
    };
    use rcgen::{Certificate, CertificateParams, SanType};
    use tempfile::tempdir;

    use super::*;
    use crate::runtime::listener::Http3Service;

    fn write_test_cert_for_name(dir: &Path, cert_name: &str, dns_name: &str) -> (String, String) {
        let mut params = CertificateParams::new(vec![dns_name.to_string()]);
        params
            .subject_alt_names
            .push(SanType::DnsName(dns_name.to_string()));
        let cert = Certificate::from_params(params).expect("failed to build cert");

        let cert_path = dir.join(format!("{cert_name}.pem"));
        let key_path = dir.join(format!("{cert_name}.key.pem"));
        std::fs::write(&cert_path, cert.serialize_pem().expect("serialize cert"))
            .expect("write cert");
        std::fs::write(&key_path, cert.serialize_private_key_pem()).expect("write key");
        (
            cert_path.to_string_lossy().to_string(),
            key_path.to_string_lossy().to_string(),
        )
    }

    fn test_config(cert: String, key: String, backend_addr: &str) -> ImpulseConfigConfig {
        let mut upstreams = HashMap::new();
        upstreams.insert(
            "api".to_string(),
            Upstream {
                load_balancing: LoadBalancing {
                    lb_type: "round-robin".to_string(),
                    key: None,
                },
                auth: Default::default(),
                host_policy: Default::default(),
                forwarded_headers: Default::default(),
                compression: Default::default(),
                cache: Default::default(),
                tls: None,
                route: RouteMatch {
                    path_prefix: Some("/".to_string()),
                    ..Default::default()
                },
                backends: vec![Backend {
                    id: "b1".to_string(),
                    address: backend_addr.to_string(),
                    protocol: Default::default(),
                    weight: 1,
                    health_check: None,
                }],
            },
        );

        ImpulseConfigConfig {
            version: 1,
            listen: Listen {
                protocol: "http3".to_string(),
                port: 9889,
                address: "127.0.0.1".to_string(),
                tls: Tls {
                    cert,
                    key,
                    certificates: vec![],
                    client_auth: ClientAuth::default(),
                },
            },
            listeners: vec![],
            upstream: upstreams,
            load_balancing: Some(LoadBalancing {
                lb_type: "round-robin".to_string(),
                key: None,
            }),
            upstream_tls: UpstreamTls::default(),
            secrets: Default::default(),
            log: Log {
                level: "info".to_string(),
                file: LogFile {
                    enabled: false,
                    path: String::new(),
                },
                format: LogFormat::Plain,
                access: Default::default(),
            },
            performance: Performance::default(),
            observability: Observability::default(),
            resilience: Resilience::default(),
            security: Security::default(),
        }
    }

    fn runtime_bundle_from_config(
        generation: u64,
        config_path: &str,
        config: &ImpulseConfigConfig,
    ) -> RuntimeBundle {
        let runtime_config = RuntimeConfig::from_config(config).expect("runtime config");
        let shared_state = Arc::new(
            Http3Service::build_shared_state_for_generation(&runtime_config, None, generation)
                .expect("runtime state"),
        );
        RuntimeBundle {
            generation,
            startup: StartupOwnedRuntimeState {
                config_path: config_path.to_string(),
                log_config: config.log.clone(),
            },
            runtime_config,
            shared_state,
        }
    }

    fn runtime_bundle_pair(
        dir: &Path,
        startup_path: &str,
        startup_backend_addr: &str,
        next_generation: u64,
        next_path: &str,
        next_backend_addr: &str,
    ) -> (RuntimeBundle, RuntimeBundle) {
        let (cert, key) = write_test_cert_for_name(dir, "server", "api.example.com");
        let startup = test_config(cert.clone(), key.clone(), startup_backend_addr);
        let reloaded = test_config(cert, key, next_backend_addr);
        (
            runtime_bundle_from_config(1, startup_path, &startup),
            runtime_bundle_from_config(next_generation, next_path, &reloaded),
        )
    }

    #[test]
    fn upstream_lb_policy_summary_exposes_canonical_strategy() {
        let dir = tempdir().expect("tempdir");
        let (cert, key) = write_test_cert_for_name(dir.path(), "server", "api.example.com");

        let mut weighted = test_config(cert.clone(), key.clone(), "127.0.0.1:7001");
        weighted
            .upstream
            .get_mut("api")
            .expect("api upstream")
            .load_balancing
            .lb_type = "random".to_string();
        let weighted_bundle = runtime_bundle_from_config(1, "weighted.yaml", &weighted);
        assert_eq!(
            summarize_upstream_lb_policies(&weighted_bundle),
            "api:random"
        );

        let mut adaptive = test_config(cert, key, "127.0.0.1:7002");
        adaptive
            .upstream
            .get_mut("api")
            .expect("api upstream")
            .load_balancing
            .lb_type = "least-connections".to_string();
        let adaptive_bundle = runtime_bundle_from_config(2, "adaptive.yaml", &adaptive);
        assert_eq!(
            summarize_upstream_lb_policies(&adaptive_bundle),
            "api:least-connections"
        );
    }

    #[test]
    fn stale_generation_swap_is_rejected_under_the_write_lock() {
        let dir = tempdir().expect("tempdir");
        let (current_bundle, next_bundle) = runtime_bundle_pair(
            dir.path(),
            "startup.yaml",
            "http://127.0.0.1:7001",
            2,
            "reloaded.yaml",
            "http://127.0.0.1:7002",
        );
        let handle = RuntimeBundleHandle::new(current_bundle);

        let error = handle
            .replace_with_archive_status(
                next_bundle,
                RuntimeGenerationRecordStatus::Previous,
                Some(99),
            )
            .expect_err("a stale expected generation must reject the swap");

        assert!(error.to_string().contains("runtime generation conflict"));
        assert_eq!(handle.current_generation(), 1);
    }

    struct CompletionSignal(Arc<AtomicBool>);

    impl Drop for CompletionSignal {
        fn drop(&mut self) {
            self.0.store(true, Ordering::Release);
        }
    }

    fn spawn_generation_task(
        bundle: &RuntimeBundle,
        completed: Arc<AtomicBool>,
    ) -> tokio::task::AbortHandle {
        let completion = CompletionSignal(completed);
        bundle
            .shared_state
            .generation_state()
            .generation_tasks
            .spawn_supervised_for_test(
                &tokio::runtime::Handle::current(),
                "test-generation-task",
                async move {
                    let _completion = completion;
                    future::pending::<()>().await;
                },
            )
    }

    mod runtime_generation_view_ownership {
        use super::*;

        #[test]
        fn current_generation_helpers_share_one_canonical_active_view() {
            let dir = tempdir().expect("tempdir");
            let (startup_bundle, _) = runtime_bundle_pair(
                dir.path(),
                "runtime.yaml",
                "http://127.0.0.1:7001",
                8,
                "unused.yaml",
                "http://127.0.0.1:7002",
            );
            let mut bundle = startup_bundle;
            bundle.generation = 7;
            let handle = RuntimeBundleHandle::new(bundle);

            let current = handle.current_view();
            let via_generation = handle.with_current_generation(|active| {
                (
                    active.generation(),
                    active.startup().config_path.clone(),
                    active
                        .runtime_config()
                        .upstreams
                        .get("api")
                        .expect("upstream")
                        .backends[0]
                        .backend
                        .address
                        .clone(),
                )
            });
            let via_view = handle.with_current_view(|view| {
                (
                    view.generation,
                    view.startup.config_path.clone(),
                    view.runtime_config
                        .upstreams
                        .get("api")
                        .expect("upstream")
                        .backends[0]
                        .backend
                        .address
                        .clone(),
                )
            });

            assert_eq!(handle.current_generation(), 7);
            assert_eq!(current.generation(), 7);
            assert_eq!(
                via_generation,
                (
                    7,
                    "runtime.yaml".to_string(),
                    "http://127.0.0.1:7001".to_string()
                )
            );
            assert_eq!(via_generation, via_view);
        }

        #[test]
        fn startup_owned_state_stays_stable_while_generation_owned_runtime_changes() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "impulse.yaml",
                "http://127.0.0.1:7001",
                2,
                "impulse.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle);

            handle.replace(next_bundle).expect("replace");

            let active = handle.current_view();
            assert_eq!(active.generation(), 2);
            assert_eq!(active.startup().config_path, "impulse.yaml");
            assert_eq!(
                active
                    .runtime_config()
                    .upstreams
                    .get("api")
                    .expect("active upstream")
                    .backends[0]
                    .backend
                    .address,
                "http://127.0.0.1:7002"
            );
        }

        #[test]
        fn current_view_helpers_follow_the_live_generation_after_replacement() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "startup.yaml",
                "http://127.0.0.1:7001",
                2,
                "reloaded.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle);

            handle.replace(next_bundle).expect("replace");

            let via_generation = handle.with_current_generation(|active| {
                (
                    active.generation(),
                    active.startup().config_path.clone(),
                    active
                        .runtime_config()
                        .upstreams
                        .get("api")
                        .expect("active upstream")
                        .backends[0]
                        .backend
                        .address
                        .clone(),
                )
            });
            let via_view = handle.with_current_view(|view| {
                (
                    view.generation,
                    view.startup.config_path.clone(),
                    view.runtime_config
                        .upstreams
                        .get("api")
                        .expect("active upstream")
                        .backends[0]
                        .backend
                        .address
                        .clone(),
                )
            });

            assert_eq!(handle.current_generation(), 2);
            assert_eq!(
                via_generation,
                (
                    2,
                    "reloaded.yaml".to_string(),
                    "http://127.0.0.1:7002".to_string()
                )
            );
            assert_eq!(via_generation, via_view);
        }

        #[test]
        fn stale_generation_views_keep_the_original_runtime_snapshot_after_replacement() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "startup.yaml",
                "http://127.0.0.1:7001",
                2,
                "reloaded.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle.clone());

            let stale = handle.current_view();
            let installed = handle.replace(next_bundle).expect("replace");

            assert_eq!(installed, 2);
            assert_eq!(handle.current_generation(), 2);
            assert_eq!(stale.generation(), 1);
            assert_eq!(stale.startup().config_path, "startup.yaml");
            assert_eq!(
                stale
                    .runtime_config()
                    .upstreams
                    .get("api")
                    .expect("stale upstream")
                    .backends[0]
                    .backend
                    .address,
                "http://127.0.0.1:7001"
            );
            assert_eq!(
                handle
                    .current()
                    .runtime_config
                    .upstreams
                    .get("api")
                    .expect("current upstream")
                    .backends[0]
                    .backend
                    .address,
                "http://127.0.0.1:7002"
            );
        }

        #[tokio::test]
        async fn bundle_replacement_retires_only_previous_generation_tasks() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "impulse.yaml",
                "http://127.0.0.1:7001",
                2,
                "impulse.yaml",
                "http://127.0.0.1:7002",
            );

            let retired_completed = Arc::new(AtomicBool::new(false));
            let active_completed = Arc::new(AtomicBool::new(false));
            let _retired_task =
                spawn_generation_task(&current_bundle, Arc::clone(&retired_completed));
            let active_task = spawn_generation_task(&next_bundle, Arc::clone(&active_completed));

            let handle = RuntimeBundleHandle::new(current_bundle);
            handle.replace(next_bundle).expect("replace");
            tokio::time::sleep(Duration::from_millis(20)).await;

            assert!(
                retired_completed.load(Ordering::Acquire),
                "previous generation tasks should retire when the bundle is replaced"
            );
            assert!(
                !active_completed.load(Ordering::Acquire),
                "new generation tasks should remain active after replacement"
            );

            active_task.abort();
            tokio::time::sleep(Duration::from_millis(20)).await;
            assert!(active_completed.load(Ordering::Acquire));
        }
    }

    mod runtime_generation_history {
        use super::*;

        #[test]
        fn replacement_retains_previous_generation_as_rollback_candidate() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "startup.yaml",
                "http://127.0.0.1:7001",
                2,
                "reloaded.yaml",
                "http://127.0.0.1:7002",
            );
            let previous_generation = current_bundle.generation;
            let handle = RuntimeBundleHandle::new(current_bundle);

            handle.replace(next_bundle).expect("replace");

            let history = handle.generation_history();
            assert_eq!(history[0].generation(), 2);
            assert_eq!(history[0].status(), RuntimeGenerationRecordStatus::Active);
            assert_eq!(history[1].generation(), previous_generation);
            assert_eq!(history[1].status(), RuntimeGenerationRecordStatus::Previous);
            let rollback = handle
                .rollback_candidate(previous_generation)
                .expect("previous generation should be retained");
            assert_eq!(rollback.generation, previous_generation);
        }

        #[test]
        fn replacement_marks_older_retained_generations_as_superseded() {
            let dir = tempdir().expect("tempdir");
            let (bundle_one, bundle_two) = runtime_bundle_pair(
                dir.path(),
                "one.yaml",
                "http://127.0.0.1:7001",
                2,
                "two.yaml",
                "http://127.0.0.1:7002",
            );
            let (_, mut bundle_three) = runtime_bundle_pair(
                dir.path(),
                "unused.yaml",
                "http://127.0.0.1:7003",
                3,
                "three.yaml",
                "http://127.0.0.1:7004",
            );
            bundle_three.generation = 3;
            let handle = RuntimeBundleHandle::new(bundle_one);

            handle.replace(bundle_two).expect("first replace");
            handle.replace(bundle_three).expect("second replace");

            let history = handle.generation_history();
            assert_eq!(history[0].generation(), 3);
            assert_eq!(history[0].status(), RuntimeGenerationRecordStatus::Active);
            assert_eq!(history[1].generation(), 2);
            assert_eq!(history[1].status(), RuntimeGenerationRecordStatus::Previous);
            assert_eq!(history[2].generation(), 1);
            assert_eq!(
                history[2].status(),
                RuntimeGenerationRecordStatus::Superseded
            );
            assert!(
                handle.rollback_candidate(1).is_some(),
                "superseded known-good generations should remain rollback candidates"
            );
        }

        #[test]
        fn failed_prepare_history_is_retained_without_mutating_active_generation() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, _) = runtime_bundle_pair(
                dir.path(),
                "runtime.yaml",
                "http://127.0.0.1:7001",
                2,
                "unused.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle);

            handle.record_failed_prepare(2, "could not prepare runtime generation");

            let history = handle.generation_history();
            assert_eq!(history[0].generation(), 1);
            assert_eq!(history[0].status(), RuntimeGenerationRecordStatus::Active);
            assert_eq!(history[1].generation(), 2);
            assert_eq!(
                history[1].status(),
                RuntimeGenerationRecordStatus::FailedPrepare
            );
            assert_eq!(
                history[1].note(),
                Some("could not prepare runtime generation")
            );
            assert!(history[1].bundle().is_none());
            assert_eq!(handle.current_generation(), 1);
            assert!(handle.rollback_candidate(2).is_none());
        }

        #[test]
        fn rollback_candidate_selection_prefers_active_and_excludes_failed_prepare_entries() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "startup.yaml",
                "http://127.0.0.1:7001",
                2,
                "reloaded.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle);

            let active = handle
                .rollback_candidate(1)
                .expect("active generation should be addressable as a rollback target");
            assert_eq!(active.generation, 1);

            handle.record_failed_prepare(9, "candidate not fully prepared");
            assert!(
                handle.rollback_candidate(9).is_none(),
                "failed-prepare entries must not be exposed as rollback candidates"
            );

            handle.replace(next_bundle).expect("replace");
            let previous = handle
                .rollback_candidate(1)
                .expect("previous known-good generation should stay rollbackable");
            assert_eq!(previous.generation, 1);
        }

        #[cfg(feature = "response-cache")]
        #[test]
        fn cache_namespace_rotates_only_for_incompatible_activation() {
            let dir = tempdir().expect("tempdir");
            let (cert, key) = write_test_cert_for_name(dir.path(), "server", "api.example.com");
            let mut config = test_config(cert, key, "127.0.0.1:7001");
            config
                .upstream
                .get_mut("api")
                .expect("api upstream")
                .cache
                .enabled = true;

            let initial = runtime_bundle_from_config(1, "initial.yaml", &config);
            let handle = RuntimeBundleHandle::new(initial);
            assert_eq!(handle.current_with_response_cache_namespace().1, 1);

            let compatible = runtime_bundle_from_config(2, "compatible.yaml", &config);
            handle.replace(compatible).expect("compatible activation");
            assert_eq!(handle.current_with_response_cache_namespace().1, 1);

            config
                .upstream
                .get_mut("api")
                .expect("api upstream")
                .cache
                .max_ttl_secs = 30;
            let incompatible = runtime_bundle_from_config(3, "incompatible.yaml", &config);
            handle
                .replace(incompatible)
                .expect("incompatible activation");
            assert_eq!(handle.current_with_response_cache_namespace().1, 3);
        }

        #[cfg(feature = "response-cache")]
        #[test]
        fn compatible_cache_reload_records_evictions_in_active_metrics() {
            let dir = tempdir().expect("tempdir");
            let (cert, key) = write_test_cert_for_name(dir.path(), "server", "api.example.com");
            let mut config = test_config(cert, key, "127.0.0.1:7001");
            let cache_policy = &mut config.upstream.get_mut("api").expect("api upstream").cache;
            cache_policy.enabled = true;
            cache_policy.max_entries = 1;

            let initial = runtime_bundle_from_config(1, "initial.yaml", &config);
            let handle = RuntimeBundleHandle::new(initial);
            let initial_metrics = Arc::clone(&handle.current_view().shared_services().metrics);
            let cache = handle.response_cache().expect("configured response cache");
            assert_eq!(cache.admit_test_entry("first"), 0);
            assert_eq!(cache.admit_test_entry("second"), 1);
            assert!(
                initial_metrics
                    .render_prometheus()
                    .contains("impulse_response_cache_outcomes_total{outcome=\"eviction\"} 1\n")
            );

            let compatible = runtime_bundle_from_config(2, "compatible.yaml", &config);
            handle.replace(compatible).expect("compatible activation");
            let active_metrics = Arc::clone(&handle.current_view().shared_services().metrics);
            assert!(!Arc::ptr_eq(&initial_metrics, &active_metrics));
            assert_eq!(handle.current_with_response_cache_namespace().1, 1);

            assert_eq!(cache.admit_test_entry("third"), 1);
            assert!(
                initial_metrics
                    .render_prometheus()
                    .contains("impulse_response_cache_outcomes_total{outcome=\"eviction\"} 1\n")
            );
            assert!(
                active_metrics
                    .render_prometheus()
                    .contains("impulse_response_cache_outcomes_total{outcome=\"eviction\"} 1\n")
            );
        }

        #[cfg(feature = "api-key-auth")]
        #[test]
        fn reload_diff_detects_backend_listener_and_auth_field_changes_safely() {
            let dir = tempdir().expect("tempdir");
            let (cert, key) = write_test_cert_for_name(dir.path(), "server", "api.example.com");
            let (next_cert, next_key) =
                write_test_cert_for_name(dir.path(), "server-next", "api.example.com");
            let mut current_config = test_config(cert, key, "127.0.0.1:7001");
            {
                let api = current_config
                    .upstream
                    .get_mut("api")
                    .expect("api upstream");
                api.auth.api_key = Some(ApiKeyAuth {
                    header_name: "x-api-key".to_string(),
                    keys: vec!["old-api-key-sentinel".to_string()],
                });
            }

            let mut next_config = current_config.clone();
            next_config.listen.tls.cert = next_cert;
            next_config.listen.tls.key = next_key;
            let api = next_config.upstream.get_mut("api").expect("api upstream");
            api.backends[0].address = "127.0.0.1:7002".to_string();
            api.backends[0].weight = 9;
            api.auth.api_key = Some(ApiKeyAuth {
                header_name: "x-api-key".to_string(),
                keys: vec!["new-api-key-sentinel".to_string()],
            });

            let current = runtime_bundle_from_config(1, "current.yaml", &current_config);
            let next = runtime_bundle_from_config(2, "next.yaml", &next_config);
            let diff = crate::runtime::activation::build_reload_diff_for_test(&current, &next);
            let entry = |domain: &str| {
                diff.entries
                    .iter()
                    .find(|entry| entry.domain == domain)
                    .expect("diff domain")
            };

            let listeners = entry("listeners");
            assert_eq!(
                listeners.change,
                crate::runtime::activation::ReloadChangeKind::Modified
            );
            assert!(listeners.summary.contains("server-next.pem"));

            let backends = entry("backend_policies");
            assert_eq!(
                backends.change,
                crate::runtime::activation::ReloadChangeKind::Modified
            );
            assert!(backends.summary.contains("127.0.0.1:7001"));
            assert!(backends.summary.contains("127.0.0.1:7002"));
            assert!(backends.summary.contains(":9:"));

            let auth = entry("auth_admission_resilience");
            assert_eq!(
                auth.change,
                crate::runtime::activation::ReloadChangeKind::Modified
            );
            assert!(auth.summary.contains("sensitive_values=changed"));
            for secret in ["old-api-key-sentinel", "new-api-key-sentinel"] {
                assert!(!auth.summary.contains(secret), "summary leaked {secret}");
            }

            let mut external_before = current_config.clone();
            let api = external_before
                .upstream
                .get_mut("api")
                .expect("api upstream");
            api.auth.api_key = None;
            api.auth.external_auth = Some(ExternalAuth::Http {
                endpoint: "https://auth-before.example.com/check?api_key=old-url-secret-sentinel"
                    .to_string(),
                request_headers: vec![ExternalAuthRequestHeader {
                    name: "x-service-token".to_string(),
                    value: "stable-header-token".to_string(),
                }],
                response_header_allowlist: Vec::new(),
                timeout_ms: 1_000,
                failure_mode: Default::default(),
            });
            let mut external_after = external_before.clone();
            external_after
                .upstream
                .get_mut("api")
                .expect("api upstream")
                .auth
                .external_auth = Some(ExternalAuth::Http {
                endpoint: "https://auth-after.example.com/check?api_key=new-url-secret-sentinel"
                    .to_string(),
                request_headers: vec![ExternalAuthRequestHeader {
                    name: "x-service-token".to_string(),
                    value: "stable-header-token".to_string(),
                }],
                response_header_allowlist: Vec::new(),
                timeout_ms: 1_000,
                failure_mode: Default::default(),
            });
            let external_before =
                runtime_bundle_from_config(3, "external-before.yaml", &external_before);
            let external_after =
                runtime_bundle_from_config(4, "external-after.yaml", &external_after);
            let external_diff = crate::runtime::activation::build_reload_diff_for_test(
                &external_before,
                &external_after,
            );
            let external_auth = external_diff
                .entries
                .iter()
                .find(|entry| entry.domain == "auth_admission_resilience")
                .expect("auth diff domain");
            assert_eq!(
                external_auth.change,
                crate::runtime::activation::ReloadChangeKind::Modified
            );
            assert!(
                external_auth
                    .summary
                    .contains("auth-before.example.com/check")
            );
            assert!(
                external_auth
                    .summary
                    .contains("auth-after.example.com/check")
            );
            assert!(external_auth.summary.contains("sensitive_values=changed"));
            assert!(!external_auth.summary.contains("old-url-secret-sentinel"));
            assert!(!external_auth.summary.contains("new-url-secret-sentinel"));
        }

        #[test]
        fn runtime_observability_metrics_follow_active_generation_and_history_depth() {
            let dir = tempdir().expect("tempdir");
            let (current_bundle, next_bundle) = runtime_bundle_pair(
                dir.path(),
                "startup.yaml",
                "http://127.0.0.1:7001",
                2,
                "reloaded.yaml",
                "http://127.0.0.1:7002",
            );
            let handle = RuntimeBundleHandle::new(current_bundle);

            let initial_metrics = Arc::clone(&handle.current_view().shared_services().metrics);
            assert_eq!(
                initial_metrics
                    .runtime_active_generation
                    .load(Ordering::Relaxed),
                1
            );
            assert_eq!(
                initial_metrics
                    .runtime_history_depth
                    .load(Ordering::Relaxed),
                0
            );

            handle.record_generation_history_entry(GenerationHistoryEntry {
                generation: 2,
                operation: crate::runtime::activation::GenerationOperation::Validate,
                status: crate::runtime::activation::GenerationStatus::Staged,
                config_source: "startup.yaml".to_string(),
                config_version: Some(1),
                requested_by: Some("test".to_string()),
                trigger_source: Some("test".to_string()),
                requested_at_ms: 1,
                completed_at_ms: Some(2),
                summary: "validated".to_string(),
                diff: crate::runtime::activation::ReloadDiff::default(),
                rejected_changes: Vec::new(),
            });

            assert_eq!(
                initial_metrics
                    .runtime_history_depth
                    .load(Ordering::Relaxed),
                1
            );

            handle.replace(next_bundle).expect("replace");

            let next_metrics = Arc::clone(&handle.current_view().shared_services().metrics);
            assert_eq!(
                next_metrics
                    .runtime_active_generation
                    .load(Ordering::Relaxed),
                2
            );
            assert_eq!(
                next_metrics.runtime_history_depth.load(Ordering::Relaxed),
                1
            );
        }
    }
}
