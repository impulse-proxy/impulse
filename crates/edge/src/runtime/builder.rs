use std::{
    collections::{HashMap, hash_map::DefaultHasher},
    hash::{Hash, Hasher},
    net::{IpAddr, Ipv4Addr, SocketAddr as StdSocketAddr},
    sync::{Arc, RwLock},
    time::Duration,
};

use impulse_config::runtime::{
    ListenerRuntimeConfig, RuntimeBackendAddressKind, RuntimeConfig, RuntimeUpstreamPolicy,
    http3_execution_units_per_worker,
};
use impulse_contracts::PluginKind;
use impulse_errors::ProxyError;
use impulse_lb::pingora_backend::{
    GenerationBackendView, HealthRegistry, PingoraLoadBalancingRuntimeState, map_validated_backend,
};
use impulse_operations::watchdog::WatchdogCoordinator;
use impulse_plugins::{compile_generation_plugin_plans, compiled_plugin_catalog};
use impulse_transport::PingoraBackendHealthIdentity;
use log::{debug, info, warn};
use tokio::sync::Semaphore;

use crate::{
    resilience::runtime::RuntimeResilience,
    routing::index::RouteIndex,
    runtime::{
        backend::{
            lifecycle::BackendLifecycleCoordinator, resolution::RuntimeBackendResolution,
            store::RuntimeBackendResolutionStore,
        },
        generation::{
            CarriedProcessSharedServices, RouteRuntime, RuntimeGenerationState, RuntimeIdentities,
            RuntimeObservationFlags, RuntimeSharedServices,
        },
        shared_state::SharedRuntimeState,
        subsystem_mapping::{
            load_balancing_backend_inputs, load_balancing_strategy_input,
            plugin_construction_inputs, upstream_pool_from_runtime, upstream_transport_inputs,
            watchdog_runtime_config,
        },
        tasks::RuntimeTaskRegistry,
        tls::store::ListenerTlsReloadStore,
        transport::create_transport_pool,
    },
};

pub(crate) struct RuntimeBuilder;

impl RuntimeBuilder {
    pub(crate) fn unavailable_plugin_requirement(
        config: &RuntimeConfig,
    ) -> Option<(PluginKind, String)> {
        let catalog = compiled_plugin_catalog();
        let requirements = config.plugin_requirements();
        requirements
            .kinds()
            .iter()
            .copied()
            .find(|kind| !catalog.contains(*kind))
            .map(|kind| {
                let location = requirements
                    .configuration_location(kind)
                    .unwrap_or("runtime plugin configuration")
                    .to_string();
                (kind, location)
            })
    }

    pub(crate) fn rebuild_generation(
        config: &RuntimeConfig,
        carried: CarriedProcessSharedServices,
        generation: u64,
    ) -> Result<SharedRuntimeState, ProxyError> {
        let listener_tls_store = Arc::clone(&carried.listener_tls_store);
        Self::build(config, Some(carried), generation, listener_tls_store)
    }

    pub(crate) fn build(
        config: &RuntimeConfig,
        carried: Option<CarriedProcessSharedServices>,
        generation: u64,
        listener_tls_store: Arc<ListenerTlsReloadStore>,
    ) -> Result<SharedRuntimeState, ProxyError> {
        validate_plugin_availability(config)?;
        let identities = Arc::new(RuntimeIdentities::prepare(config)?);
        let plugin_plans = Arc::new(
            compile_generation_plugin_plans(
                compiled_plugin_catalog(),
                generation,
                plugin_construction_inputs(config, &identities),
            )
            .map_err(|error| {
                ProxyError::Transport(format!("failed to compile runtime plugin plans: {error}"))
            })?,
        );
        let route_execution_classes = Arc::from(
            plugin_plans
                .upstreams()
                .iter()
                .map(|plan| plan.execution_class())
                .collect::<Vec<_>>(),
        );
        let upstream_policies: Arc<[RuntimeUpstreamPolicy]> = Arc::from(
            identities
                .upstream_names()
                .map(|name| {
                    config
                        .upstreams
                        .get(name)
                        .map(|upstream| upstream.policy.clone())
                        .ok_or_else(|| {
                            ProxyError::Transport(format!(
                                "interned upstream '{name}' is missing from runtime config"
                            ))
                        })
                })
                .collect::<Result<Vec<_>, _>>()?,
        );
        #[cfg(feature = "jwt-auth")]
        let jwt_static_verification_keys: Arc<
            [Arc<[crate::quic_listener::CompiledStaticJwtKey]>],
        > = Arc::from(
            upstream_policies
                .iter()
                .zip(identities.upstream_names())
                .map(|(policy, upstream_name)| {
                    let keys = policy
                        .upstream_auth
                        .jwt
                        .as_ref()
                        .map(crate::quic_listener::compile_static_jwt_keys)
                        .transpose()
                        .map_err(|failure| {
                            ProxyError::Transport(format!(
                                "upstream '{upstream_name}' auth.jwt.static_keys[{}] failed generation-time validation: {}",
                                failure.index,
                                failure.reason.as_str(),
                            ))
                        })?
                        .unwrap_or_default();
                    Ok(Arc::from(keys.into_boxed_slice()))
                })
                .collect::<Result<Vec<_>, ProxyError>>()?,
        );
        let transport_policy = &config.policies.transport;
        let timeout_policy = &config.policies.timeouts;
        let shard_count = transport_policy.packet_shards_per_worker.max(1);
        let http3_execution_units = http3_execution_units_per_worker(shard_count);
        let topology = &transport_policy.topology;
        let quic_worker_slots = topology.http3_worker_count() * http3_execution_units;
        let pingora_worker_slots = topology.pingora_worker_count();
        let worker_slots = quic_worker_slots + pingora_worker_slots + 1;
        let control_worker_slot = worker_slots - 1;
        let mut worker_identities = Vec::with_capacity(control_worker_slot);
        for listener in config.listener_runtime_configs() {
            let listener_identity = format!(
                "listener-{}@{}",
                listener.listen.index,
                crate::net::format_bind_address(
                    &listener.listen.listen.address,
                    listener.listen.listen.port,
                )
            );
            let protocol = listener.listen.listen.protocol.trim().to_ascii_lowercase();
            for worker in 0..listener.http3_worker_count {
                let worker_slot_base =
                    listener.http3_worker_slot_base + worker * http3_execution_units;
                if shard_count > 1 {
                    worker_identities.push(crate::WorkerMetricIdentity {
                        slot: worker_slot_base,
                        listener: listener_identity.clone(),
                        protocol: protocol.clone(),
                        worker: format!("worker-{worker}-dispatcher"),
                    });
                }
                for shard in 0..shard_count {
                    let slot = worker_slot_base + usize::from(shard_count > 1) + shard;
                    worker_identities.push(crate::WorkerMetricIdentity {
                        slot,
                        listener: listener_identity.clone(),
                        protocol: protocol.clone(),
                        worker: format!("worker-{worker}-shard-{shard}"),
                    });
                }
            }
            for worker in 0..listener.pingora_worker_count {
                let slot = listener.pingora_worker_slot_base + worker;
                worker_identities.push(crate::WorkerMetricIdentity {
                    slot,
                    listener: listener_identity.clone(),
                    protocol: "http1+http2".to_string(),
                    worker: format!("worker-{worker}"),
                });
            }
        }
        let per_upstream_limit = transport_policy
            .connection_limits
            .per_upstream_inflight
            .max(1);
        let global_inflight_limit = transport_policy.connection_limits.global_inflight.max(1);
        if config.fd_limited_max_active_connections < config.configured_max_active_connections {
            warn!(
                "Active connection limit reduced by file descriptor budget scope=per_listener_group configured_limit={} fd_limited_limit={} soft_limit={:?}",
                config.configured_max_active_connections,
                config.fd_limited_max_active_connections,
                impulse_config::config::available_data_plane_file_descriptors(),
            );
        }
        info!(
            "Runtime performance concurrency effective_worker_budget={} control_plane_threads={} packet_shards_per_worker={} reuseport={} pin_http3_workers={}",
            topology.effective_worker_budget,
            transport_policy.control_plane_threads.max(1),
            shard_count,
            transport_policy.reuseport,
            transport_policy.pin_http3_workers,
        );
        info!(
            "Runtime performance inflight_limits global_inflight_limit={} per_upstream_inflight_limit={} per_backend_inflight_limit={} max_active_connections={}",
            global_inflight_limit,
            per_upstream_limit,
            transport_policy.connection_limits.per_backend,
            transport_policy.connection_limits.max_active_connections,
        );
        info!(
            "Runtime performance upstream_timeouts backend_connect_timeout_ms={} backend_timeout_ms={} backend_body_idle_timeout_ms={} backend_body_total_timeout_ms={} backend_total_request_timeout_ms={}",
            timeout_policy.backend_connect.as_millis(),
            timeout_policy.backend_request.as_millis(),
            timeout_policy.backend_body_idle.as_millis(),
            timeout_policy.backend_body_total.as_millis(),
            timeout_policy.backend_total_request.as_millis(),
        );
        info!(
            "Runtime performance request_limits client_body_idle_timeout_ms={} max_request_body_bytes={} max_response_body_bytes={} request_buffer_global_cap_bytes={} unknown_length_response_prebuffer_bytes={}",
            timeout_policy.client_body_idle.as_millis(),
            transport_policy.max_request_body_bytes,
            transport_policy.max_response_body_bytes,
            transport_policy.request_buffer_global_cap_bytes,
            transport_policy.unknown_length_response_prebuffer_bytes,
        );
        info!(
            "Runtime performance transport_buffers udp_recv_buffer_bytes={} udp_send_buffer_bytes={} h2_pool_max_idle_per_backend={} h2_pool_idle_timeout_ms={} h2_stream_window_bytes={} h2_connection_window_bytes={}",
            transport_policy.udp_recv_buffer_bytes,
            transport_policy.udp_send_buffer_bytes,
            transport_policy.backend_connections.max_idle_per_backend,
            transport_policy
                .backend_connections
                .pool_idle_timeout
                .as_millis(),
            transport_policy.backend_connections.h2_stream_window_bytes,
            transport_policy
                .backend_connections
                .h2_connection_window_bytes,
        );

        let listener_runtime_configs = config
            .listener_runtime_configs()
            .into_iter()
            .map(|listener_config| (listener_label(&listener_config), listener_config))
            .collect::<HashMap<_, _>>();
        let mut backend_resolutions = Vec::new();
        let mut seen_backend_origins: HashMap<String, (String, String)> = HashMap::new();
        let mut backend_endpoints = HashMap::new();
        let mut backend_endpoints_by_id = Vec::new();
        let mut backend_health_checks = HashMap::new();
        for upstream_name in identities.upstream_names() {
            let upstream = config.upstreams.get(upstream_name).ok_or_else(|| {
                ProxyError::Transport(format!(
                    "interned upstream '{upstream_name}' is missing from runtime config"
                ))
            })?;
            for backend in &upstream.backends {
                let endpoint = backend.endpoint.canonical.clone();
                let origin = backend.endpoint.origin.clone();
                if let Some((existing_upstream, existing_backend)) = seen_backend_origins.insert(
                    origin.clone(),
                    (upstream_name.to_string(), backend.backend.id.clone()),
                ) {
                    return Err(ProxyError::Transport(format!(
                        "duplicate backend address '{}' detected while building upstream transport pool: upstream '{}' backend '{}' conflicts with upstream '{}' backend '{}'",
                        origin,
                        upstream_name,
                        backend.backend.id,
                        existing_upstream,
                        existing_backend
                    )));
                }
                let authority_host = backend.endpoint.authority_host.clone();
                let authority_port = backend.endpoint.authority_port;
                let resolution = if matches!(
                    backend.endpoint.address_kind,
                    RuntimeBackendAddressKind::IpLiteral
                ) {
                    let ip_addr = authority_host.parse::<IpAddr>().map_err(|err| {
                        ProxyError::Transport(format!(
                            "failed to parse IP literal backend '{}' in upstream '{}' (backend '{}'): {}",
                            backend.backend.address, upstream_name, backend.backend.id, err
                        ))
                    })?;
                    RuntimeBackendResolution::ip_literal(
                        backend.backend.address.clone(),
                        authority_host,
                        authority_port,
                        vec![StdSocketAddr::new(ip_addr, authority_port)],
                    )
                } else {
                    RuntimeBackendResolution::hostname(
                        backend.backend.address.clone(),
                        authority_host,
                        authority_port,
                    )
                };
                backend_resolutions.push(resolution);
                let authority_kind = match backend.endpoint.address_kind {
                    RuntimeBackendAddressKind::IpLiteral => "ip_literal",
                    RuntimeBackendAddressKind::Hostname => "hostname",
                };
                debug!(
                    "Configured upstream TLS policy backend={} upstream={} verify_certificates={} strict_sni={} ca_file={:?} ca_dir={:?} authority_kind={}",
                    backend.backend.address,
                    upstream_name,
                    upstream.backend_tls_policy().verify_certificates,
                    upstream.backend_tls_policy().strict_sni,
                    upstream.backend_tls_policy().ca_file,
                    upstream.backend_tls_policy().ca_dir,
                    authority_kind
                );
                let endpoint = Arc::new(endpoint);
                backend_endpoints
                    .insert(backend.backend.address.clone(), endpoint.as_ref().clone());
                backend_endpoints_by_id.push(endpoint);
                if let Some(health_check) = backend.health_check.clone() {
                    backend_health_checks.insert(backend.backend.address.clone(), health_check);
                }
            }
        }

        let mut route_labels = identities
            .upstream_names()
            .map(str::to_string)
            .collect::<Vec<_>>();
        route_labels.push("unrouted".to_string());
        let routing_index = Arc::new(RouteIndex::from_runtime_upstreams(&config.upstreams));
        let metrics = Arc::new(
            crate::Metrics::new_with_runtime_labels_and_worker_identities(
                worker_slots,
                control_worker_slot,
                worker_identities,
                route_labels,
                identities.backend_names().map(str::to_string),
                config.observability.metrics.detailed_plugin_timing,
            ),
        );
        // Process-scoped: reuse the active generation's DNS resolver on reload so
        // its cache is preserved; only startup creates a fresh one.
        let backend_dns_resolver = carried
            .as_ref()
            .map(|carried| carried.backend_dns_resolver.clone())
            .unwrap_or_default();
        let backend_resolution_store =
            Arc::new(RuntimeBackendResolutionStore::new(backend_resolutions));
        let backend_lifecycle = Arc::new(BackendLifecycleCoordinator::new(Arc::clone(
            &backend_resolution_store,
        )));
        let transport_pool = create_transport_pool(
            upstream_transport_inputs(config),
            backend_dns_resolver.clone(),
            generation,
            Arc::clone(&metrics),
        )?;
        let mut upstream_pools = HashMap::new();
        let upstream_inflight = Arc::from(
            identities
                .upstream_names()
                .map(|_| Arc::new(Semaphore::new(per_upstream_limit)))
                .collect::<Vec<_>>(),
        );
        let mut pingora_selectors = Vec::with_capacity(config.upstreams.len());
        let pingora_health_registry = Arc::new(HealthRegistry::with_equivalence(|backend| {
            backend
                .ext
                .get::<PingoraBackendHealthIdentity>()
                .map_or_else(
                    || {
                        let mut hasher = DefaultHasher::new();
                        backend.hash(&mut hasher);
                        hasher.finish()
                    },
                    |identity| identity.equivalence_key(),
                )
        }));
        for (name, runtime_upstream) in &config.upstreams {
            let upstream_id = identities.upstream_id(name).ok_or_else(|| {
                ProxyError::Transport(format!(
                    "runtime upstream '{name}' has no interned identity"
                ))
            })?;
            let upstream_pool = upstream_pool_from_runtime(runtime_upstream).map_err(|err| {
                ProxyError::Transport(format!(
                    "failed to create upstream pool '{}': {}",
                    name, err
                ))
            })?;
            let selection_states = (0..runtime_upstream.backends.len())
                .map(|index| {
                    upstream_pool.backend_selection_state(index).ok_or_else(|| {
                        ProxyError::Transport(format!(
                            "upstream '{name}' has no selection state for backend {index}"
                        ))
                    })
                })
                .collect::<Result<Vec<_>, _>>()?;
            upstream_pools.insert(name.clone(), Arc::new(RwLock::new(upstream_pool)));

            let tls_identity = runtime_upstream.backend_tls_policy().clone();
            let backend_inputs = load_balancing_backend_inputs(runtime_upstream);
            let view = GenerationBackendView::new(
                generation,
                name,
                &backend_inputs,
                |backend| {
                    let endpoint = &runtime_upstream.backends[backend.index()].endpoint;
                    // shortcut: hostname membership remains logical until Pingora discovery owns DNS.
                    let address = StdSocketAddr::new(
                        endpoint
                            .authority_host
                            .parse()
                            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
                        endpoint.authority_port,
                    );
                    let backend_id = identities
                        .backend_id_at(upstream_id, backend.index())
                        .ok_or_else(|| {
                            format!(
                                "missing runtime identity for backend '{}'",
                                backend.backend_id()
                            )
                        })?;
                    let selection_state = selection_states
                        .get(backend.index())
                        .cloned()
                        .ok_or_else(|| {
                            format!(
                                "missing selection state for backend '{}'",
                                backend.backend_id()
                            )
                        })?;
                    let mut mapped = map_validated_backend(
                        backend,
                        backend_id,
                        address,
                        tls_identity.clone(),
                        selection_state,
                    )?;
                    let health_identity = transport_pool
                        .pingora_backend_health_identity(backend.configured_address())
                        .ok_or_else(|| {
                            format!(
                                "missing Pingora health identity for backend '{}'",
                                backend.configured_address()
                            )
                        })?;
                    mapped.ext.insert(health_identity);
                    Ok(mapped)
                },
                Arc::clone(&pingora_health_registry),
            )
            .map_err(|error| {
                metrics
                    .runtime_observations()
                    .inc_pingora_lb_selector_failure();
                ProxyError::Transport(format!(
                    "failed to create Pingora selector for upstream '{name}': {error}"
                ))
            })?;
            pingora_selectors.push((
                name.clone(),
                load_balancing_strategy_input(runtime_upstream.load_balancing.strategy).map_err(
                    |error| {
                        ProxyError::Transport(format!(
                            "failed to create Pingora selector for upstream '{name}': {error}"
                        ))
                    },
                )?,
                runtime_upstream
                    .load_balancing
                    .key_spec
                    .as_ref()
                    .map(crate::runtime::subsystem_mapping::request_key_input),
                view,
            ));
        }
        let pingora_load_balancing = Arc::new(
            PingoraLoadBalancingRuntimeState::new(
                generation,
                upstream_pools,
                pingora_selectors,
                pingora_health_registry,
            )
            .map_err(|error| {
                metrics
                    .runtime_observations()
                    .inc_pingora_lb_selector_failure();
                ProxyError::Transport(format!(
                    "failed to create Pingora load-balancing runtime: {error}"
                ))
            })?,
        );
        metrics
            .runtime_observations()
            .record_pingora_lb_selector_rebuild(generation, pingora_load_balancing.len());

        let mut effective_admission = config.policies.admission.clone();
        let default_route_cap_limit = per_upstream_limit.saturating_mul(2).max(1);
        if effective_admission.route_queue.default_cap > default_route_cap_limit {
            warn!(
                "resilience.route_queue.default_cap={} is above tuned limit {}; clamping for steadier timeout/admission behavior",
                effective_admission.route_queue.default_cap, default_route_cap_limit
            );
        }
        let global_route_cap_limit = global_inflight_limit.saturating_mul(2).max(1);
        if effective_admission.route_queue.global_cap > global_route_cap_limit {
            warn!(
                "resilience.route_queue.global_cap={} is above tuned limit {}; clamping for steadier timeout/admission behavior",
                effective_admission.route_queue.global_cap, global_route_cap_limit
            );
        }
        let backend_timeout_ms =
            u64::try_from(timeout_policy.backend_request.as_millis()).unwrap_or(u64::MAX);
        let tuned_high_latency = (backend_timeout_ms.saturating_mul(7) / 10).max(50);
        if effective_admission.adaptive_admission.high_latency
            > Duration::from_millis(tuned_high_latency)
        {
            warn!(
                "resilience.adaptive_admission.high_latency_ms={} is above tuned limit {}; clamping for faster overload reaction",
                effective_admission
                    .adaptive_admission
                    .high_latency
                    .as_millis(),
                tuned_high_latency
            );
        }
        effective_admission = effective_admission.with_runtime_overrides(
            default_route_cap_limit,
            global_route_cap_limit,
            Duration::from_millis(tuned_high_latency),
        );
        let resilience = Arc::new(RuntimeResilience::from_policies(
            &effective_admission,
            &identities,
        ));
        let transport_policy = Arc::new(config.policies.transport.clone());
        let observation_flags = Arc::new(RuntimeObservationFlags {
            detailed_plugin_timing: config.observability.metrics.detailed_plugin_timing,
        });
        let route_runtimes = identities
            .upstream_names()
            .map(|upstream_name| {
                let upstream_id = identities.upstream_id(upstream_name).ok_or_else(|| {
                    ProxyError::Transport(format!(
                        "interned upstream '{upstream_name}' has no runtime identity"
                    ))
                })?;
                let index = upstream_id.get() as usize;
                let upstream_policy = upstream_policies.get(index).ok_or_else(|| {
                    ProxyError::Transport(format!(
                        "upstream '{upstream_name}' has no runtime policy"
                    ))
                })?;
                let plugin_plan = plugin_plans.upstream_plan(upstream_id).ok_or_else(|| {
                    ProxyError::Transport(format!(
                        "upstream '{upstream_name}' has no compiled plugin plan"
                    ))
                })?;
                let selector = pingora_load_balancing
                    .selector_by_id(upstream_id)
                    .cloned()
                    .ok_or_else(|| {
                        ProxyError::Transport(format!(
                            "upstream '{upstream_name}' has no compiled selector"
                        ))
                    })?;
                let upstream_pool = pingora_load_balancing
                    .upstream_pool_by_id(upstream_id)
                    .cloned()
                    .ok_or_else(|| {
                        ProxyError::Transport(format!(
                            "upstream '{upstream_name}' has no compiled upstream pool"
                        ))
                    })?;
                Ok(RouteRuntime {
                    plugin_plan,
                    upstream_policy: Arc::new(upstream_policy.clone()),
                    selector,
                    upstream_pool,
                    retry_policy: Arc::clone(&resilience.retry_budget),
                    observation_flags: Arc::clone(&observation_flags),
                })
            })
            .collect::<Result<Vec<_>, ProxyError>>()?;
        let route_runtimes = Arc::from(route_runtimes);
        // Process-scoped: reuse the active generation's watchdog on reload so an
        // in-flight restart/drain is not silently reset; only startup creates one.
        let watchdog = match &carried {
            Some(carried) => Arc::clone(&carried.watchdog),
            None => Arc::new(WatchdogCoordinator::from_runtime_config(
                &watchdog_runtime_config(&config.policies.admission.watchdog),
            )),
        };
        let process_tasks = carried
            .as_ref()
            .map(|carried| Arc::clone(&carried.process_tasks))
            .unwrap_or_else(|| Arc::new(RuntimeTaskRegistry::new()));
        let connection_capacities = carried
            .as_ref()
            .map(|carried| Arc::clone(&carried.connection_capacities))
            .unwrap_or_else(|| Arc::new(std::sync::Mutex::new(HashMap::new())));
        connection_capacities
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner)
            .retain(|listener, _| listener_runtime_configs.contains_key(listener));
        Ok(SharedRuntimeState::from_parts(
            RuntimeSharedServices {
                listener_tls_store,
                transport_pool,
                backend_lifecycle,
                backend_resolution_store,
                backend_dns_resolver,
                metrics,
                watchdog,
                process_tasks,
                connection_capacities,
            },
            RuntimeGenerationState {
                identities,
                listener_runtime_configs: Arc::new(listener_runtime_configs),
                backend_endpoints: Arc::new(backend_endpoints),
                backend_endpoints_by_id: Arc::from(backend_endpoints_by_id),
                backend_health_checks: Arc::new(backend_health_checks),
                upstream_policies,
                transport_policy,
                observation_flags,
                plugin_plans,
                route_execution_classes,
                route_runtimes,
                #[cfg(feature = "jwt-auth")]
                jwt_static_verification_keys,
                pingora_load_balancing,
                upstream_inflight,
                global_inflight: Arc::new(Semaphore::new(global_inflight_limit)),
                async_policy_execution: Arc::new(Semaphore::new(global_inflight_limit)),
                routing_index,
                resilience,
                generation_tasks: Arc::new(RuntimeTaskRegistry::new()),
            },
        ))
    }
}

fn validate_plugin_availability(config: &RuntimeConfig) -> Result<(), ProxyError> {
    let Some((missing, location)) = RuntimeBuilder::unavailable_plugin_requirement(config) else {
        return Ok(());
    };
    Err(ProxyError::Transport(format!(
        "configuration '{location}' requires plugin kind '{}' which is not compiled into this binary",
        missing.label()
    )))
}

fn listener_label(config: &ListenerRuntimeConfig) -> String {
    crate::net::format_bind_address(&config.listen.listen.address, config.listen.listen.port)
}
