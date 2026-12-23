//! Canonical runtime-ready configuration for the rest of the system.
//!
//! `RuntimeConfig` and the types re-exported from this module are the validated,
//! normalized outputs that downstream crates should consume. Interpreter-only
//! shaping details stay internal to the runtime lowering modules.

use std::{collections::HashMap, fmt, net::IpAddr};

use crate::config::{
    Backend, ClientAuth, Config, ForwardedHeaderPolicy, Listen, Observability, Performance,
    ProtocolPolicy, Resilience, Secrets, Security, TlsCertificate, Upstream, UpstreamHostPolicy,
    UpstreamHostPolicyMode, UpstreamTls, available_data_plane_file_descriptors,
};

mod affinity;
mod listeners;
mod plugins;
mod policies;
mod secrets;
mod upstreams;

// Keep a fixed budget for runtime-owned descriptors such as logs, DNS, and telemetry.
const PINGORA_POOL_RUNTIME_FD_RESERVE: usize = 64;

pub use self::{
    affinity::WorkerAffinity,
    plugins::RuntimePluginRequirements,
    policies::{
        RuntimeAdmissionPolicy, RuntimeAlternateBackendPolicy, RuntimeApiKeyAuth,
        RuntimeAuthPolicy, RuntimeBackendAddressKind, RuntimeBackendConnectionPolicy,
        RuntimeBackendDnsPolicy, RuntimeBackendEndpoint, RuntimeBackendHealthCheck,
        RuntimeBackendTlsPolicy, RuntimeBackendTransportKind, RuntimeBrownoutPolicy,
        RuntimeCircuitBreakerPolicy, RuntimeConnectionLimits, RuntimeDataPlaneTopology,
        RuntimeExternalAuth, RuntimeExternalAuthFailureMode, RuntimeExternalAuthRequestHeader,
        RuntimeJwtAuth, RuntimeJwtVerificationKey, RuntimeListenerPolicySet,
        RuntimeListenerWorkerAllocation, RuntimeLoadBalancingPolicy, RuntimeLoadBalancingStrategy,
        RuntimePolicySet, RuntimeQuotaBackendFailurePolicy, RuntimeQuotaCounterBackend,
        RuntimeQuotaEnforcementMode, RuntimeQuotaLocalFallback, RuntimeQuotaPolicy,
        RuntimeQuotaPolicySet, RuntimeQuotaSelectorDimension, RuntimeQuotaSelectorMatcher,
        RuntimeQuotaWindow, RuntimeRateLimitPolicy, RuntimeRequestKeySpec,
        RuntimeResponseCachePolicy, RuntimeResponseCompressionPolicy, RuntimeRetryBudgetPolicy,
        RuntimeRouteHostPattern, RuntimeRouteMatchPolicy, RuntimeRouteQueuePolicy,
        RuntimeScopedRateLimitPolicy, RuntimeTimeoutPolicy, RuntimeTransportPolicy,
        RuntimeWatchdogPolicy, http3_execution_units_per_worker,
    },
    secrets::{
        FilesystemSecretProvider, LiteralSecretProvider, RuntimeResolvedSecret,
        RuntimeResolvedSecretMetadata, RuntimeSecretProvider, RuntimeSecretResolutionError,
        RuntimeSecretResolutionErrorKind, RuntimeSecretResolver, RuntimeSecretSourceKind,
        resolve_config_secrets, resolve_file_secret_path,
    },
};

#[derive(Debug, Clone)]
pub struct RuntimeConfig {
    pub version: u32,
    pub listeners: Vec<RuntimeListener>,
    pub upstreams: HashMap<String, RuntimeUpstream>,
    pub configured_pingora_idle_capacity: usize,
    pub fd_limited_pingora_idle_capacity: usize,
    pub effective_pingora_idle_capacity: usize,
    pub configured_max_active_connections: usize,
    pub fd_limited_max_active_connections: usize,
    pub pingora_idle_capacity_per_worker_by_listener: Vec<usize>,
    pub worker_affinity: WorkerAffinity,
    pub secrets: Secrets,
    pub policies: RuntimePolicySet,
    pub performance: Performance,
    pub observability: Observability,
    pub resilience: Resilience,
    pub security: Security,
}

impl RuntimeConfig {
    pub fn from_config(config: &Config) -> Result<Self, RuntimeConfigError> {
        let resolved_config = resolve_config_secrets(config)?;
        let policies = RuntimePolicySet::from_config(&resolved_config)?;
        let listeners = listeners::runtime_listeners(&resolved_config)?;
        let upstreams = upstreams::normalize_upstreams(&resolved_config, &policies)?;
        let backend_count = upstreams
            .values()
            .map(|upstream| upstream.backends.len())
            .sum::<usize>()
            .max(1);
        let configured_pingora_idle_capacity = policies
            .transport
            .backend_connections
            .max_idle_per_backend
            .saturating_mul(backend_count);
        let fd_limited_pingora_idle_capacity = fd_limited_pingora_idle_capacity(
            configured_pingora_idle_capacity,
            available_data_plane_file_descriptors(),
            &policies,
            &resolved_config,
        );
        let (effective_pingora_idle_capacity, pingora_idle_capacity_per_worker_by_listener) =
            policies
                .transport
                .topology
                .distribute_pingora_idle_capacity(fd_limited_pingora_idle_capacity);
        let configured_max_active_connections =
            policies.transport.connection_limits.max_active_connections;
        let fd_limited_max_active_connections = fd_limited_max_active_connections(
            configured_max_active_connections,
            available_data_plane_file_descriptors(),
            effective_pingora_idle_capacity,
            &policies,
            &resolved_config,
        );
        let mut policies = policies;
        policies.transport.connection_limits.max_active_connections =
            fd_limited_max_active_connections;
        let worker_affinity = WorkerAffinity::from_topology(
            &policies.transport.topology,
            policies.transport.packet_shards_per_worker,
        );
        Ok(Self {
            version: resolved_config.version,
            listeners,
            upstreams,
            configured_pingora_idle_capacity,
            fd_limited_pingora_idle_capacity,
            effective_pingora_idle_capacity,
            configured_max_active_connections,
            fd_limited_max_active_connections,
            pingora_idle_capacity_per_worker_by_listener,
            worker_affinity,
            secrets: resolved_config.secrets.clone(),
            policies,
            performance: resolved_config.performance.clone(),
            observability: resolved_config.observability.clone(),
            resilience: resolved_config.resilience.clone(),
            security: resolved_config.security.clone(),
        })
    }

    pub fn listener_runtime_configs(&self) -> Vec<ListenerRuntimeConfig> {
        let topology = &self.policies.transport.topology;

        self.listeners
            .iter()
            .cloned()
            .map(|listen| {
                let allocation = topology.listener_workers.get(listen.index);
                let pingora_worker_count = allocation.map_or(0, |workers| workers.pingora_workers);
                let http3_worker_count = allocation.map_or(0, |workers| workers.http3_workers);
                let http3_worker_slot_base =
                    allocation.map_or(0, |workers| workers.http3_worker_slot_base);
                let pingora_worker_slot_base =
                    allocation.map_or(0, |workers| workers.pingora_worker_slot_base);
                let tls = listen.tls.clone();
                ListenerRuntimeConfig {
                    listen,
                    pingora_worker_count,
                    http3_worker_count,
                    http3_worker_slot_base,
                    pingora_worker_slot_base,
                    worker_affinity: self.worker_affinity.clone(),
                    policies: RuntimeListenerPolicySet {
                        timeouts: self.policies.timeouts.clone(),
                        admission: self.policies.admission.clone(),
                        transport: self.policies.transport.clone(),
                        tls,
                    },
                    performance: self.performance.clone(),
                    observability: self.observability.clone(),
                }
            })
            .collect()
    }

    pub fn primary_listener_runtime_config(&self) -> Option<ListenerRuntimeConfig> {
        self.listener_runtime_configs().into_iter().next()
    }

    #[must_use]
    pub fn plugin_requirements(&self) -> RuntimePluginRequirements {
        RuntimePluginRequirements::from_runtime_config(self)
    }

    #[cfg(test)]
    pub(crate) fn upstreams_as_config(&self) -> HashMap<String, Upstream> {
        self.upstreams
            .iter()
            .map(|(name, upstream)| (name.clone(), upstream.as_config_upstream()))
            .collect()
    }
}

fn fd_limited_pingora_idle_capacity(
    configured_capacity: usize,
    file_descriptor_limit: Option<usize>,
    policies: &RuntimePolicySet,
    config: &Config,
) -> usize {
    let Some(file_descriptor_limit) = file_descriptor_limit else {
        return configured_capacity;
    };

    let topology = &policies.transport.topology;
    let listener_descriptors = topology
        .listener_workers
        .iter()
        .map(|allocation| {
            let pingora_sockets: usize = if allocation.pingora_workers == 0 {
                0
            } else if config.performance.reuseport {
                allocation.pingora_workers
            } else {
                1
            };
            let http3_sockets: usize = if allocation.http3_workers == 0 {
                0
            } else if config.performance.reuseport || allocation.http3_workers > 1 {
                allocation.http3_workers
            } else {
                1
            };
            pingora_sockets.saturating_add(http3_sockets)
        })
        .fold(0usize, usize::saturating_add);
    let connection_groups = topology
        .pingora_listener_groups
        .saturating_add(topology.http3_listener_groups);
    // Keep at most half the soft limit reserved for active connections so
    // low-limit shells can retain a small idle pool. Admission is separately
    // capped against the remaining descriptor budget below.
    let active_connection_descriptors = policies
        .transport
        .connection_limits
        .max_active_connections
        .min(file_descriptor_limit / connection_groups.max(1) / 2)
        .saturating_mul(connection_groups);
    let metrics_descriptors = if config.observability.metrics.enabled {
        config
            .observability
            .metrics
            .max_connections
            .saturating_add(1)
    } else {
        0
    };
    let control_api_descriptors = if config.observability.control_api.enabled {
        config
            .observability
            .control_api
            .max_connections
            .saturating_add(1)
    } else {
        0
    };
    let control_service_descriptors = metrics_descriptors.saturating_add(control_api_descriptors);
    let reserved_descriptors = listener_descriptors
        .saturating_add(active_connection_descriptors)
        .saturating_add(control_service_descriptors)
        .saturating_add(PINGORA_POOL_RUNTIME_FD_RESERVE);

    configured_capacity.min(file_descriptor_limit.saturating_sub(reserved_descriptors))
}

fn fd_limited_max_active_connections(
    configured_limit: usize,
    file_descriptor_limit: Option<usize>,
    idle_capacity: usize,
    policies: &RuntimePolicySet,
    config: &Config,
) -> usize {
    let Some(file_descriptor_limit) = file_descriptor_limit else {
        return configured_limit;
    };

    let topology = &policies.transport.topology;
    let listener_descriptors = topology
        .listener_workers
        .iter()
        .map(|allocation| {
            let pingora_sockets = if allocation.pingora_workers == 0 {
                0
            } else if config.performance.reuseport {
                allocation.pingora_workers
            } else {
                1
            };
            let http3_sockets = if allocation.http3_workers == 0 {
                0
            } else if config.performance.reuseport || allocation.http3_workers > 1 {
                allocation.http3_workers
            } else {
                1
            };
            pingora_sockets.saturating_add(http3_sockets)
        })
        .fold(0usize, usize::saturating_add);
    let metrics_descriptors = if config.observability.metrics.enabled {
        config
            .observability
            .metrics
            .max_connections
            .saturating_add(1)
    } else {
        0
    };
    let control_api_descriptors = if config.observability.control_api.enabled {
        config
            .observability
            .control_api
            .max_connections
            .saturating_add(1)
    } else {
        0
    };
    let reserved_descriptors = listener_descriptors
        .saturating_add(metrics_descriptors)
        .saturating_add(control_api_descriptors)
        .saturating_add(PINGORA_POOL_RUNTIME_FD_RESERVE)
        .saturating_add(idle_capacity);
    let connection_groups = topology
        .pingora_listener_groups
        .saturating_add(topology.http3_listener_groups)
        .max(1);
    // Budget one downstream and one upstream descriptor per active connection.
    let active_connection_capacity =
        file_descriptor_limit.saturating_sub(reserved_descriptors) / 2 / connection_groups;

    configured_limit.min(active_connection_capacity)
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuntimeConfigError {
    ConfigInvalid(String),
    TlsMaterialInvalid(String),
    SecretResolutionFailed(String),
    BackendAddressInvalid {
        upstream: String,
        backend: String,
        address: String,
        reason: String,
    },
    DuplicateRouteAmbiguity {
        upstream: String,
        existing_upstream: String,
        host: Option<String>,
        path_prefix: Option<String>,
        method: Option<String>,
    },
    ListenerBindConflict {
        current: String,
        existing: String,
        address: String,
        port: u16,
    },
    UnsupportedPolicyCombination(String),
}

impl RuntimeConfigError {
    pub fn category(&self) -> &'static str {
        match self {
            Self::ConfigInvalid(_) => "config_invalid",
            Self::TlsMaterialInvalid(_) => "tls_material_invalid",
            Self::SecretResolutionFailed(_) => "secret_resolution_failed",
            Self::BackendAddressInvalid { .. } => "backend_address_invalid",
            Self::DuplicateRouteAmbiguity { .. } => "duplicate_route_ambiguity",
            Self::ListenerBindConflict { .. } => "listener_bind_conflict",
            Self::UnsupportedPolicyCombination(_) => "unsupported_policy_combination",
        }
    }
}

impl fmt::Display for RuntimeConfigError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::ConfigInvalid(message)
            | Self::TlsMaterialInvalid(message)
            | Self::SecretResolutionFailed(message)
            | Self::UnsupportedPolicyCombination(message) => {
                write!(f, "{}: {}", self.category(), message)
            }
            Self::BackendAddressInvalid {
                upstream,
                backend,
                address,
                reason,
            } => write!(
                f,
                "{}: upstream '{}' backend '{}' address '{}' is invalid: {}",
                self.category(),
                upstream,
                backend,
                address,
                reason
            ),
            Self::DuplicateRouteAmbiguity {
                upstream,
                existing_upstream,
                host,
                path_prefix,
                method,
            } => write!(
                f,
                "{}: upstream '{}' conflicts with upstream '{}' for host={:?} path_prefix={:?} method={:?}",
                self.category(),
                upstream,
                existing_upstream,
                host,
                path_prefix,
                method
            ),
            Self::ListenerBindConflict {
                current,
                existing,
                address,
                port,
            } => write!(
                f,
                "{}: {} duplicates {} on {}:{}",
                self.category(),
                current,
                existing,
                address,
                port
            ),
        }
    }
}

impl std::error::Error for RuntimeConfigError {}

#[derive(Debug, Clone)]
pub struct RuntimeListener {
    pub index: usize,
    pub source: RuntimeListenerSource,
    pub listen: Listen,
    pub tls: RuntimeListenerTls,
}

#[derive(Debug, Clone)]
pub struct ListenerRuntimeConfig {
    pub listen: RuntimeListener,
    pub pingora_worker_count: usize,
    pub http3_worker_count: usize,
    pub http3_worker_slot_base: usize,
    pub pingora_worker_slot_base: usize,
    pub worker_affinity: WorkerAffinity,
    pub policies: RuntimeListenerPolicySet,
    pub performance: Performance,
    pub observability: Observability,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RuntimeListenerSource {
    LegacyListen,
    ExplicitListeners,
}

#[derive(Debug, Clone)]
pub struct RuntimeListenerTls {
    pub default_identity: RuntimeTlsIdentity,
    pub sni_identities: HashMap<String, RuntimeTlsIdentity>,
    pub client_auth: ClientAuth,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTlsIdentity {
    pub cert_path: String,
    pub key_path: String,
}

#[derive(Debug, Clone)]
pub struct RuntimeUpstream {
    pub name: String,
    pub load_balancing: RuntimeLoadBalancingPolicy,
    pub route: RuntimeRouteMatchPolicy,
    pub policy: RuntimeUpstreamPolicy,
    pub effective_tls: UpstreamTls,
    pub backends: Vec<RuntimeBackend>,
    pub(crate) backend_tls_policy: RuntimeBackendTlsPolicy,
}

impl RuntimeUpstream {
    pub fn backend_tls_policy(&self) -> &RuntimeBackendTlsPolicy {
        &self.backend_tls_policy
    }
}

#[derive(Debug, Clone)]
pub struct RuntimeBackend {
    pub backend: Backend,
    pub endpoint: RuntimeBackendEndpoint,
    pub health_check: Option<RuntimeBackendHealthCheck>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeHostPolicy(pub UpstreamHostPolicy);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeForwardedHeaderPolicy(pub ForwardedHeaderPolicy);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeProtocolPolicy(pub ProtocolPolicy);

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct RuntimeUpstreamPolicy {
    /// Upstream-owned auth policy selected after route lookup resolves an upstream.
    pub upstream_auth: RuntimeAuthPolicy,
    pub host: RuntimeHostPolicy,
    pub forwarded_headers: RuntimeForwardedHeaderPolicy,
    pub response_cache: RuntimeResponseCachePolicy,
    pub response_compression: RuntimeResponseCompressionPolicy,
    pub protocol: RuntimeProtocolPolicy,
}

// NOTE: Public-API `RuntimeConfig::from_config` contract tests live in the
// regression suite at `crates/config/tests/regression/`. The tests kept here are
// the ones that reach crate-internal items — the private `listeners` module's
// `runtime_listeners` and the `#[cfg(test)] pub(crate)` `upstreams_as_config`
// helper — which are not reachable from an external integration-test crate.
#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{listeners::runtime_listeners, *};
    use crate::config::{
        Config, ForwardedHeaderPolicyMode, Listen, LoadBalancing, RouteMatch, Tls, TlsCertificate,
        Upstream, UpstreamHostPolicyMode, UpstreamProtocol,
    };

    fn sample_config() -> Config {
        let mut config = Config {
            version: 1,
            listen: Listen {
                protocol: "http3".to_string(),
                port: 443,
                address: "0.0.0.0".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/default.pem".to_string(),
                    key: "/tmp/tls/default.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
            listeners: Vec::new(),
            upstream: HashMap::new(),
            load_balancing: None,
            upstream_tls: UpstreamTls::default(),
            secrets: Default::default(),
            log: crate::config::Log::default(),
            performance: Performance::default(),
            observability: Observability::default(),
            resilience: Resilience::default(),
            security: Security::default(),
        };

        config.upstream.insert(
            "api".to_string(),
            Upstream {
                load_balancing: LoadBalancing {
                    lb_type: "round-robin".to_string(),
                    key: None,
                },
                auth: Default::default(),
                host_policy: UpstreamHostPolicy {
                    mode: UpstreamHostPolicyMode::Rewrite,
                    host: Some("api.internal".to_string()),
                },
                forwarded_headers: ForwardedHeaderPolicy {
                    mode: ForwardedHeaderPolicyMode::Append,
                },
                compression: Default::default(),
                cache: Default::default(),
                tls: None,
                route: RouteMatch {
                    host: Some("api.example.com".to_string()),
                    path_prefix: Some("/".to_string()),
                    method: None,
                },
                backends: vec![Backend {
                    id: "api-1".to_string(),
                    address: "https://api.internal:8443".to_string(),
                    protocol: Default::default(),
                    weight: 100,
                    health_check: None,
                }],
            },
        );

        config
    }

    fn fd_limited_capacity_for(config: &Config, file_descriptor_limit: usize) -> usize {
        let policies = RuntimePolicySet::from_config(config).expect("runtime policies");
        let configured_capacity = config.performance.h2_pool_max_idle_per_backend;
        fd_limited_pingora_idle_capacity(
            configured_capacity,
            Some(file_descriptor_limit),
            &policies,
            config,
        )
    }

    #[test]
    fn fd_limited_pingora_idle_capacity_survives_common_descriptor_limits() {
        for file_descriptor_limit in [1_024, 4_096, 65_535] {
            let default_config = sample_config();
            assert_eq!(
                fd_limited_capacity_for(&default_config, file_descriptor_limit),
                256,
                "default max_active_connections at fd limit {file_descriptor_limit}"
            );

            let mut explicit_config = sample_config();
            explicit_config.performance.max_active_connections = 1_000;
            assert_eq!(
                fd_limited_capacity_for(&explicit_config, file_descriptor_limit),
                256,
                "explicit max_active_connections at fd limit {file_descriptor_limit}"
            );
        }
    }

    fn fd_limited_max_active_for(
        config: &Config,
        file_descriptor_limit: Option<usize>,
        idle_capacity: usize,
    ) -> usize {
        let policies = RuntimePolicySet::from_config(config).expect("runtime policies");
        fd_limited_max_active_connections(
            policies.transport.connection_limits.max_active_connections,
            file_descriptor_limit,
            idle_capacity,
            &policies,
            config,
        )
    }

    #[test]
    fn fd_limited_max_active_connections_is_unchanged_without_a_limit_or_with_headroom() {
        let config = sample_config();
        let configured = RuntimePolicySet::from_config(&config)
            .expect("runtime policies")
            .transport
            .connection_limits
            .max_active_connections;
        assert_eq!(fd_limited_max_active_for(&config, None, 256), configured);
        assert_eq!(
            fd_limited_max_active_for(&config, Some(1_000_000), 256),
            configured
        );
    }

    #[test]
    fn fd_limited_max_active_connections_shrinks_with_the_descriptor_limit() {
        let config = sample_config();
        let at_4096 = fd_limited_max_active_for(&config, Some(4_096), 256);
        let at_1024 = fd_limited_max_active_for(&config, Some(1_024), 256);
        let at_256 = fd_limited_max_active_for(&config, Some(256), 62);
        let at_128 = fd_limited_max_active_for(&config, Some(128), 0);

        assert!(at_4096 > at_1024 && at_1024 > at_256 && at_256 >= at_128);
        assert!(at_1024 > 0, "1024 must still admit connections");
        // One downstream and one upstream descriptor per active connection
        // must fit inside the soft limit.
        assert!(at_1024 * 2 <= 1_024);
        assert!(at_256 * 2 <= 256);
        assert!(at_128 * 2 <= 128);
    }

    #[test]
    fn fd_limited_max_active_connections_never_raises_an_explicit_limit() {
        let mut config = sample_config();
        config.performance.max_active_connections = 50;
        assert_eq!(fd_limited_max_active_for(&config, Some(1_024), 256), 50);
        assert_eq!(fd_limited_max_active_for(&config, Some(65_535), 256), 50);
    }

    #[test]
    fn fd_limited_max_active_connections_does_not_underflow_on_tiny_limits() {
        let config = sample_config();
        assert_eq!(fd_limited_max_active_for(&config, Some(0), 0), 0);
        assert_eq!(fd_limited_max_active_for(&config, Some(8), 256), 0);
    }

    #[test]
    fn runtime_upstream_carries_canonical_lb_auth_and_tls_shapes() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ca = rcgen::generate_simple_self_signed(vec!["upstream-ca".to_string()])
            .expect("build upstream ca");
        let ca_path = dir.path().join("upstream-ca.pem");
        std::fs::write(&ca_path, ca.serialize_pem().expect("serialize upstream ca"))
            .expect("write upstream ca");

        let mut config = sample_config();
        let upstream = config.upstream.get_mut("api").expect("api upstream");
        upstream.load_balancing = LoadBalancing {
            lb_type: "sticky-cid".to_string(),
            key: Some("header:x-user-id".to_string()),
        };
        upstream.auth.api_key = Some(crate::config::ApiKeyAuth {
            header_name: "x-api-key".to_string(),
            keys: vec!["secret-1".to_string()],
        });
        upstream.tls = Some(UpstreamTls {
            verify_certificates: false,
            strict_sni: false,
            ca_file: Some(ca_path.to_string_lossy().to_string()),
            ca_dir: None,
            client_certificate: None,
            client_certificate_ref: None,
            client_key: None,
            client_key_ref: None,
        });
        config.resilience.scoped_rate_limits = vec![crate::config::ScopedRateLimit {
            name: "client-default".to_string(),
            scope: crate::config::ScopedRateLimitScope::Client,
            requests_per_sec: 10,
            burst: 20,
            key: Some("peer_ip".to_string()),
            route_allowlist: vec!["api".to_string()],
            idle_ttl_secs: 30,
            missing_identity: Default::default(),
            max_identities: crate::config::ScopedRateLimit::default_max_identities(),
            overflow: Default::default(),
        }];

        let runtime = RuntimeConfig::from_config(&config).expect("runtime config");
        let api = runtime.upstreams.get("api").expect("api runtime upstream");

        assert_eq!(
            api.load_balancing.strategy,
            RuntimeLoadBalancingStrategy::StickyCid
        );
        assert_eq!(api.load_balancing.key.as_deref(), Some("header:x-user-id"));
        assert_eq!(
            api.policy
                .upstream_auth
                .api_key
                .as_ref()
                .map(|auth| auth.header_name.as_str()),
            Some("x-api-key")
        );
        assert_eq!(
            api.backend_tls_policy().ca_file.as_deref(),
            Some(ca_path.to_string_lossy().as_ref())
        );
        assert_eq!(runtime.policies.rate_limits.scoped_limits.len(), 1);
        assert_eq!(
            runtime.policies.rate_limits.scoped_limits[0].idle_ttl,
            Duration::from_secs(30)
        );
    }

    #[test]
    fn runtime_upstreams_as_config_canonicalizes_route_and_lb_shapes() {
        let mut config = sample_config();
        let upstream = config.upstream.get_mut("api").expect("api upstream");
        upstream.load_balancing = LoadBalancing {
            lb_type: "cid_sticky".to_string(),
            key: Some("header:x-user-id".to_string()),
        };
        upstream.route = RouteMatch {
            host: Some("API.EXAMPLE.COM:443.".to_string()),
            path_prefix: Some("/v1".to_string()),
            method: Some("get".to_string()),
        };
        upstream.backends[0].protocol = UpstreamProtocol::Http2;

        let runtime = RuntimeConfig::from_config(&config).expect("runtime config");
        let runtime_upstream = runtime.upstreams.get("api").expect("api runtime upstream");
        let exported = runtime
            .upstreams_as_config()
            .remove("api")
            .expect("api exported upstream");

        assert_eq!(
            runtime_upstream.load_balancing.strategy,
            RuntimeLoadBalancingStrategy::StickyCid
        );
        assert_eq!(
            runtime_upstream.load_balancing.key_spec,
            Some(RuntimeRequestKeySpec::Header("x-user-id".to_string()))
        );
        assert!(
            !runtime_upstream
                .load_balancing
                .alternate_backend
                .readonly_lb_pick
        );
        assert!(
            runtime_upstream
                .load_balancing
                .alternate_backend
                .healthy_fallback
        );
        assert_eq!(
            runtime_upstream.route.host.as_deref(),
            Some("api.example.com:443")
        );
        assert_eq!(runtime_upstream.route.method.as_deref(), Some("GET"));
        assert_eq!(runtime_upstream.route.path_prefix.as_deref(), Some("/v1"));
        assert_eq!(exported.load_balancing.lb_type, "sticky-cid");
        assert_eq!(exported.route.host.as_deref(), Some("api.example.com:443"));
        assert_eq!(exported.route.method.as_deref(), Some("GET"));
        assert_eq!(exported.route.path_prefix.as_deref(), Some("/v1"));
        assert_eq!(
            runtime_upstream.backends[0].endpoint.transport_kind,
            RuntimeBackendTransportKind::H2
        );
        assert_eq!(exported.backends[0].protocol, UpstreamProtocol::Http2);
    }

    #[test]
    fn runtime_config_rejects_whitespace_only_route_host_without_path_prefix() {
        let mut config = sample_config();
        let upstream = config.upstream.get_mut("api").expect("api upstream");
        upstream.route = RouteMatch {
            host: Some("   ".to_string()),
            path_prefix: None,
            method: None,
        };

        assert!(RuntimeConfig::from_config(&config).is_err());
    }

    #[test]
    fn runtime_config_reports_http3_shard_minimum_worker_budget() {
        let mut config = sample_config();
        config.performance.worker_threads = 3;
        config.performance.worker_threads_explicit = true;
        config.performance.packet_shards_per_worker = 2;
        config.performance.reuseport = true;

        let err = RuntimeConfig::from_config(&config)
            .expect_err("one Pingora worker and two HTTP/3 shards need four slots");
        assert_eq!(
            err.to_string(),
            "config_invalid: performance.worker_threads=3 is below the minimum of 4 data-plane slots required by the configured listener/protocol groups (1 Pingora listener groups × 1 worker plus 1 HTTP/3 listener groups × 3 execution units per worker (packet_shards_per_worker=2))"
        );
    }

    #[test]
    fn runtime_config_rejects_malformed_route_host() {
        let mut config = sample_config();
        let upstream = config.upstream.get_mut("api").expect("api upstream");
        upstream.route = RouteMatch {
            host: Some("[missing-end".to_string()),
            path_prefix: None,
            method: None,
        };

        assert!(RuntimeConfig::from_config(&config).is_err());
    }

    #[test]
    fn runtime_listeners_uses_legacy_listen_when_explicit_list_is_empty() {
        let config = sample_config();
        let listeners = runtime_listeners(&config).expect("legacy listeners");

        assert_eq!(listeners.len(), 1);
        assert_eq!(listeners[0].source, RuntimeListenerSource::LegacyListen);
        assert_eq!(listeners[0].listen.port, 443);
    }

    #[test]
    fn runtime_listeners_prefer_explicit_listeners() {
        let mut config = sample_config();
        config.listeners = vec![
            Listen {
                protocol: "http3".to_string(),
                port: 8443,
                address: "127.0.0.1".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/explicit-1.pem".to_string(),
                    key: "/tmp/tls/explicit-1.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
            Listen {
                protocol: "http3".to_string(),
                port: 9443,
                address: "127.0.0.2".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/explicit-2.pem".to_string(),
                    key: "/tmp/tls/explicit-2.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
        ];

        let listeners = runtime_listeners(&config).expect("explicit listeners");

        assert_eq!(listeners.len(), 2);
        assert_eq!(
            listeners[0].source,
            RuntimeListenerSource::ExplicitListeners
        );
        assert_eq!(
            listeners[1].source,
            RuntimeListenerSource::ExplicitListeners
        );
        assert_eq!(listeners[0].listen.port, 8443);
        assert_eq!(listeners[1].listen.port, 9443);
    }

    #[test]
    fn runtime_listener_tls_uses_legacy_pair_as_default_identity() {
        let mut config = sample_config();
        config.listen.tls.cert = "/tmp/tls/cert.pem".to_string();
        config.listen.tls.key = "/tmp/tls/key.pem".to_string();
        config.listen.tls.certificates = vec![TlsCertificate {
            server_name: "api.example.com".to_string(),
            cert: "/tmp/tls/api.pem".to_string(),
            key: "/tmp/tls/api.key".to_string(),
        }];

        let listeners = runtime_listeners(&config).expect("runtime listeners");
        let tls = &listeners[0].tls;

        assert_eq!(
            tls.default_identity,
            RuntimeTlsIdentity {
                cert_path: "/tmp/tls/cert.pem".to_string(),
                key_path: "/tmp/tls/key.pem".to_string(),
            }
        );
        assert!(tls.sni_identities.contains_key("api.example.com"));
    }

    #[test]
    fn runtime_listener_tls_uses_first_sni_identity_as_default_when_legacy_pair_is_absent() {
        let mut config = sample_config();
        config.listen.tls.cert.clear();
        config.listen.tls.key.clear();
        config.listen.tls.certificates = vec![
            TlsCertificate {
                server_name: "api.example.com".to_string(),
                cert: "/tmp/tls/api.pem".to_string(),
                key: "/tmp/tls/api.key".to_string(),
            },
            TlsCertificate {
                server_name: "WWW.EXAMPLE.COM".to_string(),
                cert: "/tmp/tls/www.pem".to_string(),
                key: "/tmp/tls/www.key".to_string(),
            },
        ];

        let listeners = runtime_listeners(&config).expect("runtime listeners");
        let tls = &listeners[0].tls;

        assert_eq!(
            tls.default_identity,
            RuntimeTlsIdentity {
                cert_path: "/tmp/tls/api.pem".to_string(),
                key_path: "/tmp/tls/api.key".to_string(),
            }
        );
        assert_eq!(
            tls.sni_identities.get("api.example.com"),
            Some(&RuntimeTlsIdentity {
                cert_path: "/tmp/tls/api.pem".to_string(),
                key_path: "/tmp/tls/api.key".to_string(),
            })
        );
        assert_eq!(
            tls.sni_identities.get("www.example.com"),
            Some(&RuntimeTlsIdentity {
                cert_path: "/tmp/tls/www.pem".to_string(),
                key_path: "/tmp/tls/www.key".to_string(),
            })
        );
    }

    #[test]
    fn runtime_listeners_reject_duplicate_effective_bindings() {
        let mut config = sample_config();
        config.listeners = vec![
            Listen {
                protocol: "http3".to_string(),
                port: 8443,
                address: "127.0.0.1".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/dup-1.pem".to_string(),
                    key: "/tmp/tls/dup-1.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
            Listen {
                protocol: "http3".to_string(),
                port: 8443,
                address: "127.0.0.1".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/dup-2.pem".to_string(),
                    key: "/tmp/tls/dup-2.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
        ];

        let err = runtime_listeners(&config).expect_err("duplicate listeners must fail");
        assert_eq!(err.category(), "listener_bind_conflict");
        assert!(err.to_string().contains("duplicates"));
    }

    #[test]
    fn runtime_listeners_reject_duplicate_bindings_after_address_normalization() {
        let mut config = sample_config();
        config.listeners = vec![
            Listen {
                protocol: "http3".to_string(),
                port: 8443,
                address: "LOCALHOST".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/dup-1.pem".to_string(),
                    key: "/tmp/tls/dup-1.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
            Listen {
                protocol: "http3".to_string(),
                port: 8443,
                address: "localhost".to_string(),
                tls: Tls {
                    cert: "/tmp/tls/dup-2.pem".to_string(),
                    key: "/tmp/tls/dup-2.key".to_string(),
                    certificates: Vec::new(),
                    client_auth: ClientAuth::default(),
                },
            },
        ];

        let err = runtime_listeners(&config).expect_err("normalized duplicates must fail");
        assert_eq!(err.category(), "listener_bind_conflict");
        assert_eq!(
            err.to_string(),
            "listener_bind_conflict: localhost:8443 (listener #1) duplicates LOCALHOST:8443 (listener #0) on localhost:8443"
        );
    }

    #[test]
    fn runtime_listener_rejects_surrounding_address_whitespace() {
        let mut config = sample_config();
        config.listen.address = " 127.0.0.1".to_string();

        let err = runtime_listeners(&config).expect_err("padded listener address must fail");

        assert_eq!(err.category(), "config_invalid");
        assert!(
            err.to_string()
                .contains("listen.address must not have leading or trailing whitespace")
        );
    }

    #[test]
    fn runtime_listener_tls_rejects_partial_legacy_pair() {
        let mut config = sample_config();
        config.listen.tls.cert = "/tmp/tls/cert.pem".to_string();
        config.listen.tls.key.clear();

        let err = runtime_listeners(&config).expect_err("partial legacy pair must fail");
        assert_eq!(err.category(), "tls_material_invalid");
        assert!(
            err.to_string()
                .contains("listen.tls.cert and listen.tls.key must both be set")
        );
    }

    #[test]
    fn runtime_listener_tls_rejects_duplicate_sni_names() {
        let mut config = sample_config();
        config.listen.tls.certificates = vec![
            TlsCertificate {
                server_name: "api.example.com".to_string(),
                cert: "/tmp/tls/api.pem".to_string(),
                key: "/tmp/tls/api.key".to_string(),
            },
            TlsCertificate {
                server_name: "API.EXAMPLE.COM".to_string(),
                cert: "/tmp/tls/api-2.pem".to_string(),
                key: "/tmp/tls/api-2.key".to_string(),
            },
        ];

        let err = runtime_listeners(&config).expect_err("duplicate sni names must fail");
        assert_eq!(err.category(), "tls_material_invalid");
        assert!(err.to_string().contains("duplicate server_name"));
    }
}
