use std::{
    any::Any,
    collections::HashMap,
    fmt,
    sync::{Arc, RwLock, atomic::Ordering},
    thread::{self, ThreadId},
    time::{Duration, Instant},
};

use async_trait::async_trait;
use bytes::Bytes;
use impulse_bridge::response::{
    ResponseBodyMode, ResponseNormalizationProtocol, ResponseProtocolConstraints,
    normalize_response_trailers,
};
use impulse_config::{backend_endpoint::BackendEndpoint, runtime::ListenerRuntimeConfig};
use impulse_contracts::{
    AlternateBackendFailureReason, HealthFailureReason, IngressProtocol, OverloadDecision,
    OverloadDecisionReason, PluginExecutionObservation, PluginExecutionOutcome,
    PluginHeaderMutation, PluginKind, PluginPhase, PluginRejection, PluginRejectionReason,
    PluginRequestView, RequestDecision as AdmissionPolicyDecision, RetryAttemptTelemetryReason,
    TunnelMode,
};
use impulse_errors::{
    BridgeError, PoolError, ProxyError, RequestFailure, RetryPolicyDecision,
    classify_upstream_proxy_error, is_idempotent_method, upstream_failure_response,
};
use impulse_lb::{BackendSelectionInput, upstream_pool::UpstreamPool};
#[cfg(feature = "response-cache")]
use impulse_observability::ResponseCacheOutcome;
#[cfg(feature = "response-compression")]
use impulse_observability::ResponseCompressionAction;
pub use impulse_pingora_ingress::PingoraListenerTask;
use impulse_pingora_ingress::{
    ConnectionAdmission, PingoraDrainState, PingoraListenerConfig, create_listener_service,
    spawn_listener,
};
#[cfg(feature = "response-cache")]
use impulse_plugins::CachePluginFillDecision;
#[cfg(feature = "external-auth")]
use impulse_plugins::CompiledAsyncRequestPlugin;
#[cfg(feature = "response-cache")]
use impulse_plugins::ResponseCacheKeyParts;
use impulse_plugins::{AsyncRequestPluginExecutionGuard, RouteExecutionClass};
#[cfg(feature = "response-cache")]
use impulse_policy::ResponseCacheRepresentation;
use impulse_utils::telemetry::request_path_for_telemetry;
#[cfg(feature = "response-cache")]
use pingora_cache::{CacheKey, CacheMeta, CachePhase, NoCacheReason, RespCacheable};
#[cfg(feature = "response-compression")]
use pingora_core::protocols::http::compression::Algorithm;
use pingora_core::{
    Error, ErrorSource, ErrorType, HTTPStatus, InternalError, Result,
    apps::ServerApp,
    protocols::{Digest, Stream},
    server::{ShutdownWatch, configuration::ServerConf},
    services::listening::Service,
    upstreams::peer::HttpPeer,
};
use pingora_http::{RequestHeader, ResponseHeader};
use pingora_proxy::{FailToProxy, HttpProxy, ProxyHttp, Session, http_proxy};
use rustls::{
    server::{ClientHello, ResolvesServerCert},
    sign::CertifiedKey,
};
use smallvec::SmallVec;
use tokio::sync::OwnedSemaphorePermit;

use self::{
    error::{
        PingoraUpstreamProtocol, classify_pingora_proxy_error, is_local_fd_exhaustion,
        pingora_peer_protocol,
    },
    request::PingoraRequestContext as IngressRequestContext,
    response::{
        apply_normalized_response_headers, build_response_header, write_downstream_response,
        write_error_response, write_local_response,
    },
    tunnel::{
        classify_tunnel, configure_tunnel_peer, configure_tunnel_proxy, tunnel_cache_flags,
        tunnel_response_established,
    },
};

mod error;
mod request;
mod response;
mod tunnel;

#[cfg(feature = "external-auth")]
use crate::edge_core::request_execution::execute_compiled_external_auth;
#[cfg(feature = "response-cache")]
use crate::edge_core::response_processing::{CacheLookupProcessingInput, process_cache_lookup};
#[cfg(feature = "connection-rate-limit")]
use crate::runtime::connection::plugin::execute_listener_connection_plan;
use crate::{
    OverloadShedReason, REQUEST_ID_COUNTER,
    edge_core::{
        body_guardrails::{
            BodyTimeoutKind, REQUEST_BODY_TOO_LARGE_BODY, RESPONSE_BODY_TOO_LARGE_BODY,
            RequestBodyGuardrailConfig, RequestBodyGuardrailDecision, RequestBodyGuardrailInput,
            ResponseBodyGuardrailConfig, ResponseBodyGuardrailDecision, ResponseBodyGuardrailInput,
            checked_request_body_ingress, checked_response_body_guardrails,
            evaluate_request_body_timeouts,
        },
        request_completion::RequestCompletion,
        request_execution::{
            EdgeRequestService, PluginRequestExecutionInput, PluginRequestExecutionOutcome,
            PluginTerminalObservation, RequestExecutionInput, ResolvedRequestPolicy,
            ResolvedRouteTarget, RouteResolutionError,
        },
        request_validation::validate_http_request_parts,
        response_processing::{
            ResponseProcessingInput, ResponseProcessingResult, RouteDecisionHeader,
            apply_route_decision_header, process_response,
        },
        retry::RetryCoordinator,
    },
    quic_listener::{
        BackendCandidate, ForwardingSelectionService, SelectionScope, TargetResolutionRequest,
    },
    runtime::{
        bundle::{RuntimeBundle, RuntimeBundleHandle},
        connection::{
            auth::{PendingHeaderMutation, PendingHeaderOverride, pending_header_override},
            outcome::{
                AdmissionOutcomeClass, BackendHealthObservationInput, BackendOutcomeTarget,
                ClassifiedBackendFailureInput, RouteOutcomeTarget, observe_admission_outcome,
                observe_backend_response_status_and_log,
                observe_classified_backend_failure_and_log, observe_proxy_error_outcome,
                observe_route_decision, observe_status_outcome,
                publish_passive_readiness_transition,
            },
            stream::AdmissionPermits,
        },
        listener::Http3Service,
        tls::store::ListenerTlsReloadStore,
    },
};

#[cfg(feature = "response-compression")]
const RESPONSE_GZIP_LEVEL: u32 = 6;

struct AccessLogError<'a>(Option<&'a Error>);

impl fmt::Display for AccessLogError<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(error) => fmt::Display::fmt(error, formatter),
            None => formatter.write_str("-"),
        }
    }
}

pub(crate) struct PingoraEdgeRequestState {
    pub(crate) runtime: Arc<RuntimeBundle>,
    pub(crate) route: Option<ResolvedRouteTarget>,
    tunnel: Option<PingoraTunnelState>,
    passthrough: bool,
    pub(crate) policy: Option<ResolvedRequestPolicy>,
    auth_header_mutations: Option<SmallVec<[PendingHeaderMutation; 4]>>,
    pub(crate) completion: RequestCompletion,
    _admission_permits: Option<AdmissionPermits>,
    terminal_classification: Option<PingoraTerminalClassification>,
    response_processing: Option<ResponseProcessingResult>,
    #[cfg(feature = "response-cache")]
    response_cache_representation: Option<ResponseCacheRepresentation>,
    #[cfg(feature = "response-cache")]
    response_cache_bypass_recorded: bool,
    selected_backend: Option<PingoraSelectedBackend>,
    retry_transport_identity: Option<Arc<BackendEndpoint>>,
    plugin_execution: AsyncRequestPluginExecutionGuard,
    drain: Arc<PingoraDrainState>,
}

#[derive(Clone, Copy)]
struct PingoraTunnelState {
    mode: TunnelMode,
}

pub(crate) type PingoraRequestContext = IngressRequestContext<PingoraEdgeRequestState>;

impl PingoraEdgeRequestState {
    fn release_admission_permits(&mut self) {
        self._admission_permits.take();
    }

    fn worker_slot(&self) -> usize {
        self.runtime
            .shared_state
            .shared_services()
            .metrics
            .current_worker_slot()
    }

    fn tunnel_response_established(&self, method: &str, status: http::StatusCode) -> bool {
        self.tunnel
            .is_some_and(|tunnel| tunnel_response_established(tunnel.mode, method, status))
    }

    fn policy_header<'a>(&'a self, headers: &'a http::HeaderMap, name: &str) -> Option<&'a [u8]> {
        match pending_header_override(self.auth_header_mutations.as_deref(), name.as_bytes()) {
            PendingHeaderOverride::Value(value) => Some(value),
            PendingHeaderOverride::Removed => None,
            PendingHeaderOverride::Unchanged => headers.get(name).map(http::HeaderValue::as_bytes),
        }
    }
}

enum PingoraTerminalClassification {
    Admission(AdmissionOutcomeClass),
    Error(ProxyError),
}

impl Drop for PingoraEdgeRequestState {
    fn drop(&mut self) {
        self.release_admission_permits();
        self.completion.complete();
        self.drain.request_finished();
    }
}

struct PingoraSelectedBackend {
    id: impulse_contracts::BackendId,
    address: Arc<str>,
    pool: Arc<RwLock<UpstreamPool>>,
    index: usize,
    transport_identity: Arc<BackendEndpoint>,
    selected_at: Instant,
    finish_status: Option<u16>,
    failure_handled: bool,
    passive_health_recorded: bool,
}

impl Drop for PingoraSelectedBackend {
    fn drop(&mut self) {
        if let Ok(mut pool) = self.pool.write() {
            pool.finish_request(self.index, self.selected_at.elapsed(), self.finish_status);
        }
    }
}

pub(crate) struct PingoraEdgeRequestService {
    runtime: RuntimeBundleHandle,
    drain: Arc<PingoraDrainState>,
}

impl PingoraEdgeRequestService {
    fn process_response_head(
        session: &Session,
        upstream_response: &ResponseHeader,
        ctx: &PingoraRequestContext,
    ) -> Result<ResponseProcessingResult> {
        #[cfg(not(any(feature = "response-cache", feature = "response-compression")))]
        let _ = session;
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let route = ctx.route.as_ref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress request filter did not resolve a route",
            )
        })?;
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let plugin_plan = route.runtime.plugin_plan.as_ref();
        let method = ctx.method.as_deref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress request filter did not validate a method",
            )
        })?;
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let request_headers = &session.req_header().headers;
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let request_header = |name: &str| ctx.policy_header(request_headers, name);
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let has_response_plugins =
            !plugin_plan.cache_policy().is_empty() || !plugin_plan.response_policy().is_empty();
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let plugin_request = if has_response_plugins {
            let path = ctx.path.as_deref().ok_or_else(|| {
                Error::explain(
                    InternalError,
                    "Pingora ingress request filter did not validate a path",
                )
            })?;
            let peer_address = session
                .client_addr()
                .and_then(|address| address.as_inet())
                .copied()
                .unwrap_or_else(|| ([0, 0, 0, 0], 0).into());
            Some(PluginRequestView {
                request_id: ctx.request_id,
                generation: plugin_plan.generation(),
                worker_slot: ctx.worker_slot(),
                runtime_route_id: route.route_id,
                route_id: Some(route.upstream_name.as_ref()),
                upstream_name: route.upstream_name.as_ref(),
                method,
                path,
                authority: ctx.authority.as_deref(),
                peer_address,
                headers: Some(&request_header),
                has_body: ctx.content_length.is_some_and(|length| length > 0)
                    || ctx.body_bytes_received > 0,
                body_replayable: ctx.request_body_replayable,
                ingress_protocol: if session.downstream_session.is_http2() {
                    IngressProtocol::Http2
                } else {
                    IngressProtocol::Http1
                },
            })
        } else {
            None
        };
        let tunnel_response = ctx.tunnel_response_established(method, upstream_response.status);
        let body_mode = if tunnel_response {
            ResponseBodyMode::TunnelSuccess
        } else if method.eq_ignore_ascii_case("HEAD") {
            ResponseBodyMode::HeadRequest
        } else {
            ResponseBodyMode::Normal
        };
        Ok(process_response(ResponseProcessingInput {
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            metrics: &ctx.runtime.shared_state.shared_services().metrics,
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            plugin_plan,
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            plugin_request,
            status: upstream_response.status,
            upstream_headers: &upstream_response.headers,
            body_mode,
            constraints: pingora_response_constraints(tunnel_response),
            #[cfg(feature = "response-compression")]
            request_method: method,
            #[cfg(feature = "response-compression")]
            request_headers: has_response_plugins.then_some(request_headers),
            #[cfg(feature = "response-cache")]
            cache_fill_enabled: ctx.response_cache_representation.is_some(),
            #[cfg(feature = "response-cache")]
            cache_representation: ctx.response_cache_representation.map(|representation| {
                match representation {
                    ResponseCacheRepresentation::Get => "get",
                    ResponseCacheRepresentation::Head => "head",
                }
            }),
            #[cfg(feature = "response-cache")]
            now: std::time::SystemTime::now(),
        }))
    }

    fn select_backend(
        &self,
        session: &Session,
        ctx: &mut PingoraRequestContext,
    ) -> Result<PingoraSelectedBackend> {
        let route = ctx.route.as_ref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress request filter did not resolve a route",
            )
        })?;
        let route_id = route.route_id;
        let upstream_id = route.upstream_id;
        let route_runtime = route.runtime.clone();
        let retry_backend = ctx.retry_backend.take();
        let retry_transport_identity =
            retry_backend.and_then(|_| ctx.retry_transport_identity.take());
        let state = ctx.runtime.shared_state.generation_state();
        let pool = Arc::clone(&route_runtime.upstream_pool);
        let (backend_id, backend_addr, backend_index, transport_identity) =
            if let Some((backend_id, index)) = retry_backend {
                let transport_identity = retry_transport_identity.ok_or_else(|| {
                    Error::explain(
                        InternalError,
                        "Pingora ingress retry backend has no transport identity",
                    )
                })?;
                if state.identities.backend_id_at(upstream_id, index) != Some(backend_id) {
                    return Error::e_explain(
                        InternalError,
                        "Pingora ingress retry backend is no longer available",
                    );
                }
                let Some(available) = route_runtime
                    .selector
                    .available_backend(backend_id)
                    .filter(|backend| backend.index() == index)
                else {
                    return Error::e_explain(
                        InternalError,
                        "Pingora ingress retry backend is no longer available",
                    );
                };
                if !available.try_admit_request() {
                    route_runtime
                        .selector
                        .set_backend_enabled(backend_id, false);
                    return Error::e_explain(
                        InternalError,
                        "Pingora ingress retry backend exhausted its probe budget",
                    );
                }
                available.begin_request();
                (
                    backend_id,
                    available.configured_address_arc(),
                    index,
                    transport_identity,
                )
            } else {
                let method = ctx.method.as_deref().ok_or_else(|| {
                    Error::explain(
                        InternalError,
                        "Pingora ingress request filter did not validate a method",
                    )
                })?;
                let path = ctx.path.as_deref().ok_or_else(|| {
                    Error::explain(
                        InternalError,
                        "Pingora ingress request filter did not validate a path",
                    )
                })?;
                let request = session.req_header();
                let header_lookup = |name: &str| {
                    request
                        .headers
                        .get(name)
                        .and_then(|value| value.to_str().ok())
                };
                let selection_request = TargetResolutionRequest::new(
                    method,
                    path,
                    ctx.authority.as_deref(),
                    None,
                    Some(&header_lookup),
                );
                let selected = ForwardingSelectionService::select_backend(
                    &selection_request,
                    &route_runtime.selector,
                    &state.backend_endpoints_by_id,
                    SelectionScope {
                        generation: ctx.runtime.generation,
                        begin_request: true,
                        worker_slot: ctx.worker_slot(),
                    },
                    ctx.runtime.shared_state.shared_services().metrics.as_ref(),
                )
                .map_err(|error| {
                    Error::because(InternalError, "backend selection failed", error)
                })?;
                route_runtime.retry_policy.mark_primary(route_id);
                ctx.lb_key = Some(selected.lb_key);
                (
                    selected.backend_id,
                    selected.backend_addr,
                    selected.backend_index,
                    selected.transport_identity,
                )
            };
        Ok(PingoraSelectedBackend {
            id: backend_id,
            address: backend_addr,
            pool,
            index: backend_index,
            transport_identity,
            selected_at: Instant::now(),
            finish_status: None,
            failure_handled: false,
            passive_health_recorded: false,
        })
    }
}

pub(crate) struct PingoraConnectionLimitedApp {
    proxy: Arc<HttpProxy<PingoraEdgeRequestService>>,
    runtime: RuntimeBundleHandle,
    listener_label: String,
    drain: Arc<PingoraDrainState>,
}

pub(crate) struct PingoraRuntimeConnectionAdmission {
    runtime: RuntimeBundleHandle,
    listener_label: String,
}

struct PingoraWorkerSlots {
    base: usize,
    count: usize,
    control_slot: usize,
    next: std::sync::atomic::AtomicUsize,
    by_thread: RwLock<HashMap<ThreadId, usize>>,
}

impl PingoraWorkerSlots {
    fn new(base: usize, count: usize, control_slot: usize) -> Self {
        Self {
            base,
            count,
            control_slot,
            next: std::sync::atomic::AtomicUsize::new(0),
            by_thread: RwLock::new(HashMap::new()),
        }
    }

    fn bind_current_thread(&self, metrics: &crate::Metrics) -> usize {
        let thread_id = thread::current().id();
        let bound = self
            .by_thread
            .read()
            .unwrap_or_else(|error| error.into_inner())
            .get(&thread_id)
            .copied();
        let slot = bound.unwrap_or_else(|| {
            let mut by_thread = self
                .by_thread
                .write()
                .unwrap_or_else(|error| error.into_inner());
            *by_thread.entry(thread_id).or_insert_with(|| {
                let offset = self.next.fetch_add(1, Ordering::Relaxed);
                if offset < self.count {
                    self.base + offset
                } else {
                    self.control_slot
                }
            })
        });
        metrics.bind_worker_slot(slot);
        slot
    }
}

impl std::fmt::Debug for PingoraRuntimeConnectionAdmission {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("PingoraRuntimeConnectionAdmission")
            .finish_non_exhaustive()
    }
}

#[async_trait]
impl ConnectionAdmission for PingoraRuntimeConnectionAdmission {
    async fn should_accept(&self, addr: Option<&std::net::SocketAddr>) -> bool {
        let current = self.runtime.current();
        let metrics = &current.shared_state.shared_services().metrics;
        let worker_slot = metrics.current_worker_slot();
        if current
            .listener_runtime_config(&self.listener_label)
            .is_none()
        {
            metrics.ingress_observations().inc_ingress_rate_limited();
            return false;
        }
        #[cfg(feature = "connection-rate-limit")]
        let admitted = execute_listener_connection_plan(
            current
                .shared_state
                .generation_state()
                .plugin_plans
                .connection(),
            current.generation,
            &self.listener_label,
            addr.copied(),
            worker_slot,
            metrics,
        )
        .is_ok();
        #[cfg(not(feature = "connection-rate-limit"))]
        let admitted = true;
        if !admitted {
            metrics.ingress_observations().inc_ingress_rate_limited();
        }
        admitted
    }
}

#[async_trait]
impl ServerApp for PingoraConnectionLimitedApp {
    async fn process_new(
        self: &Arc<Self>,
        stream: Stream,
        shutdown: &ShutdownWatch,
    ) -> Option<Stream> {
        let current = self.runtime.current();
        let metrics = &current.shared_state.shared_services().metrics;
        let listener = current.listener_runtime_config(&self.listener_label)?;
        let permit = self.drain.try_acquire_connection(
            listener
                .policies
                .transport
                .connection_limits
                .max_active_connections,
        );
        let Some(_permit) = permit else {
            metrics.ingress_observations().inc_connection_cap_reject();
            return None;
        };
        metrics
            .ingress_observations()
            .inc_downstream_connection_accepted();
        let reused = self.proxy.process_new(stream, shutdown).await;
        metrics
            .ingress_observations()
            .inc_downstream_connection_closed();
        reused
    }

    async fn cleanup(&self) {
        self.proxy.cleanup().await;
    }
}

struct RotatingServerCertResolver {
    listener: String,
    store: Arc<ListenerTlsReloadStore>,
}

impl std::fmt::Debug for RotatingServerCertResolver {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter
            .debug_struct("RotatingServerCertResolver")
            .field("listener", &self.listener)
            .finish_non_exhaustive()
    }
}

impl ResolvesServerCert for RotatingServerCertResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        self.store
            .certificate_resolver(&self.listener)?
            .resolve(client_hello)
    }
}

pub fn spawn_pingora_ingress_listener(
    runtime: Arc<RuntimeBundleHandle>,
    listener: ListenerRuntimeConfig,
) -> std::result::Result<PingoraListenerTask, String> {
    let address = crate::net::format_bind_address(
        &listener.listen.listen.address,
        listener.listen.listen.port,
    );
    let worker_count = listener.pingora_worker_count;
    if worker_count == 0 {
        return Err(format!(
            "Pingora listener {address} has no allocated workers"
        ));
    }
    let socket_shards = if listener.performance.reuseport {
        worker_count
    } else {
        1
    };
    let current = runtime.current();
    let configured_total_idle_capacity = current.runtime_config.configured_pingora_idle_capacity;
    let topology = &current.runtime_config.policies.transport.topology;
    let total_pingora_workers = topology.pingora_worker_count();
    if total_pingora_workers == 0 {
        return Err("runtime topology has no allocated Pingora workers".to_string());
    }
    let fd_limited_idle_capacity = current.runtime_config.fd_limited_pingora_idle_capacity;
    let per_worker_idle_capacity = current
        .runtime_config
        .pingora_idle_capacity_per_worker_by_listener
        .get(listener.listen.index)
        .copied()
        .ok_or_else(|| {
            format!(
                "runtime topology has no Pingora pool allocation for listener {}",
                listener.listen.index
            )
        })?;
    let total_idle_capacity = current.runtime_config.effective_pingora_idle_capacity;
    let first_pingora_listener = topology
        .listener_workers
        .iter()
        .find(|allocation| allocation.pingora_workers > 0)
        .is_some_and(|allocation| allocation.listener_index == listener.listen.index);
    if first_pingora_listener {
        if fd_limited_idle_capacity < configured_total_idle_capacity {
            log::warn!(
                "Pingora keepalive capacity limited by file descriptor budget scope=global total_workers={} configured_capacity={} fd_limited_capacity={} total_capacity={}",
                total_pingora_workers,
                configured_total_idle_capacity,
                fd_limited_idle_capacity,
                total_idle_capacity,
            );
        } else {
            log::info!(
                "Pingora keepalive capacity scope=global total_workers={} configured_capacity={} fd_limited_capacity={} total_capacity={}",
                total_pingora_workers,
                configured_total_idle_capacity,
                fd_limited_idle_capacity,
                total_idle_capacity,
            );
        }
    }
    log::info!(
        "Pingora keepalive capacity scope=listener listener={} listener_workers={} total_capacity={} per_worker_capacity={}",
        address,
        worker_count,
        per_worker_idle_capacity * worker_count,
        per_worker_idle_capacity,
    );
    let configuration = Arc::new(ServerConf {
        threads: worker_count,
        upstream_keepalive_pool_size: per_worker_idle_capacity,
        ..ServerConf::default()
    });
    let (service, drain, pingora_worker_slots) =
        pingora_ingress_service_for_listener(&configuration, runtime.as_ref().clone(), listener)
            .map_err(|error| format!("Failed to create Pingora listener {address}: {error}"))?;
    let metrics = Arc::clone(&current.shared_state.shared_services().metrics);
    let worker_affinity = current.runtime_config.worker_affinity.clone();
    Ok(spawn_listener(
        address,
        service,
        drain,
        worker_count,
        socket_shards,
        move || {
            let worker_slot = pingora_worker_slots.bind_current_thread(&metrics);
            worker_affinity.pin_worker_slot(worker_slot);
        },
    ))
}

#[cfg(test)]
pub(crate) fn pingora_ingress_services(
    configuration: &Arc<ServerConf>,
    runtime: RuntimeBundleHandle,
) -> Result<Vec<Service<PingoraConnectionLimitedApp>>> {
    let current = runtime.current();
    let listeners = current.runtime_config.listener_runtime_configs();
    if listeners.is_empty() {
        return Error::e_explain(
            InternalError,
            "Pingora ingress requires a configured listener",
        );
    }
    listeners
        .into_iter()
        .map(|listener| {
            pingora_ingress_service_for_listener(configuration, runtime.clone(), listener)
                .map(|(service, _, _)| service)
        })
        .collect()
}

fn pingora_ingress_service_for_listener(
    configuration: &Arc<ServerConf>,
    runtime: RuntimeBundleHandle,
    listener: ListenerRuntimeConfig,
) -> Result<(
    Service<PingoraConnectionLimitedApp>,
    Arc<PingoraDrainState>,
    Arc<PingoraWorkerSlots>,
)> {
    let listener_label = crate::net::format_bind_address(
        &listener.listen.listen.address,
        listener.listen.listen.port,
    );
    let current = runtime.current();
    let tls_store = Arc::clone(&current.shared_state.shared_services().listener_tls_store);
    let pingora_worker_slots = Arc::new(PingoraWorkerSlots::new(
        listener.pingora_worker_slot_base,
        listener.pingora_worker_count,
        current
            .shared_state
            .shared_services()
            .metrics
            .control_worker_slot(),
    ));
    let connection_admission = Arc::new(PingoraRuntimeConnectionAdmission {
        runtime: runtime.clone(),
        listener_label: listener_label.clone(),
    });
    let tls_state = Http3Service::build_listener_tls_reload_state(&listener).map_err(|error| {
        Error::because(
            InternalError,
            format!("failed to prepare Pingora ingress TLS for '{listener_label}'"),
            error,
        )
    })?;
    tls_store
        .install_listener(listener_label.clone(), tls_state)
        .map_err(|error| {
            Error::because(
                InternalError,
                format!("failed to activate Pingora ingress TLS for '{listener_label}'"),
                error,
            )
        })?;
    let client_certificate_verifier = Http3Service::build_listener_client_cert_verifier(
        &listener.listen.tls,
    )
    .map_err(|error| {
        Error::because(
            InternalError,
            format!(
                "failed to configure Pingora ingress client authentication for '{listener_label}'"
            ),
            error,
        )
    })?;
    let identity = &listener.listen.tls.default_identity;
    let listener_config = PingoraListenerConfig {
        address: listener_label.clone(),
        certificate_path: identity.cert_path.clone(),
        private_key_path: identity.key_path.clone(),
        reuse_port: listener.performance.reuseport,
        certificate_resolver: Arc::new(RotatingServerCertResolver {
            listener: listener_label.clone(),
            store: tls_store,
        }),
        client_certificate_verifier,
    };

    let drain = Arc::new(PingoraDrainState::default());
    let mut proxy = http_proxy(
        configuration,
        PingoraEdgeRequestService {
            runtime: runtime.clone(),
            drain: Arc::clone(&drain),
        },
    );
    configure_tunnel_proxy(&mut proxy);
    let service = create_listener_service(
        PingoraConnectionLimitedApp {
            proxy: Arc::new(proxy),
            runtime,
            listener_label: listener_label.clone(),
            drain: Arc::clone(&drain),
        },
        listener_config,
        connection_admission,
    )?;
    Ok((service, drain, pingora_worker_slots))
}

fn acquire_pingora_admission_permits(
    state: &crate::runtime::generation::RuntimeGenerationState,
    route_id: impulse_contracts::RouteId,
    upstream_id: impulse_contracts::UpstreamId,
) -> std::result::Result<AdmissionPermits, OverloadDecision> {
    let resilience = &state.resilience;
    // This generation-wide permit updates the same inflight counter brownout samples.
    let adaptive = impulse_policy::evaluate_adaptive_admission(
        &resilience.adaptive_admission,
        resilience.shed_retry_after_seconds,
    )?;
    let route_queue = resilience
        .route_queue
        .try_acquire(route_id)
        .map_err(|rejection| {
            let reason = match rejection {
                crate::resilience::route_queue::RouteQueueRejection::GlobalCap => {
                    OverloadDecisionReason::RouteGlobalCap
                }
                crate::resilience::route_queue::RouteQueueRejection::RouteCap => {
                    OverloadDecisionReason::RouteCap
                }
            };
            pingora_overload_decision(reason, resilience.shed_retry_after_seconds)
        })?;

    let global = Arc::clone(&state.global_inflight)
        .try_acquire_owned()
        .map_err(|_| {
            pingora_overload_decision(
                OverloadDecisionReason::GlobalInflight,
                resilience.shed_retry_after_seconds,
            )
        })?;
    let upstream_index = usize::try_from(upstream_id.get()).ok();
    let upstream_semaphore = upstream_index.and_then(|index| state.upstream_inflight.get(index));
    let upstream: OwnedSemaphorePermit = upstream_semaphore
        .cloned()
        .ok_or_else(|| {
            pingora_overload_decision(
                OverloadDecisionReason::UpstreamInflight,
                resilience.shed_retry_after_seconds,
            )
        })?
        .try_acquire_owned()
        .map_err(|_| {
            pingora_overload_decision(
                OverloadDecisionReason::UpstreamInflight,
                resilience.shed_retry_after_seconds,
            )
        })?;

    Ok(AdmissionPermits {
        _global: global,
        _upstream: upstream,
        _adaptive: adaptive,
        _route_queue: route_queue,
    })
}

fn pingora_overload_decision(
    reason: OverloadDecisionReason,
    retry_after_seconds: u32,
) -> OverloadDecision {
    OverloadDecision {
        reason,
        status: http::StatusCode::SERVICE_UNAVAILABLE,
        body: reason.response_body(),
        retry_after_seconds: retry_after_seconds.max(1),
    }
}

const fn pingora_overload_metrics_reason(reason: OverloadDecisionReason) -> OverloadShedReason {
    match reason {
        OverloadDecisionReason::Brownout => OverloadShedReason::Brownout,
        OverloadDecisionReason::AdaptiveAdmission => OverloadShedReason::AdaptiveAdmission,
        OverloadDecisionReason::RouteCap => OverloadShedReason::RouteCap,
        OverloadDecisionReason::RouteGlobalCap => OverloadShedReason::RouteGlobalCap,
        OverloadDecisionReason::GlobalInflight => OverloadShedReason::GlobalInflight,
        OverloadDecisionReason::UpstreamInflight => OverloadShedReason::UpstreamInflight,
    }
}

#[async_trait]
impl ProxyHttp for PingoraEdgeRequestService {
    type CTX = PingoraRequestContext;

    fn new_ctx(&self) -> Self::CTX {
        self.drain.request_started();
        let runtime = self.runtime.current();
        let metrics = &runtime.shared_state.shared_services().metrics;
        metrics.request_observations().inc_total();
        IngressRequestContext::new(
            PingoraEdgeRequestState {
                runtime,
                route: None,
                tunnel: None,
                passthrough: false,
                policy: None,
                auth_header_mutations: None,
                completion: RequestCompletion::default(),
                _admission_permits: None,
                terminal_classification: None,
                response_processing: None,
                #[cfg(feature = "response-cache")]
                response_cache_representation: None,
                #[cfg(feature = "response-cache")]
                response_cache_bypass_recorded: false,
                selected_backend: None,
                retry_transport_identity: None,
                plugin_execution: AsyncRequestPluginExecutionGuard::default(),
                drain: Arc::clone(&self.drain),
            },
            REQUEST_ID_COUNTER.fetch_add(1, Ordering::Relaxed),
        )
    }

    fn persist_connection_context(
        &self,
        _session: &Session,
        _ctx: &Self::CTX,
    ) -> Option<Box<dyn Any + Send + Sync>> {
        Some(Box::new(()))
    }

    fn on_connection_reuse(
        &self,
        _session: &mut Session,
        ctx: &mut Self::CTX,
        _previous_context: Box<dyn Any + Send + Sync>,
    ) {
        ctx.runtime
            .shared_state
            .shared_services()
            .metrics
            .ingress_observations()
            .inc_downstream_connection_reused();
    }

    async fn connected_to_upstream(
        &self,
        _session: &mut Session,
        reused: bool,
        peer: &HttpPeer,
        #[cfg(unix)] _fd: std::os::unix::io::RawFd,
        #[cfg(windows)] _socket: std::os::windows::io::RawSocket,
        _digest: Option<&Digest>,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let metrics = ctx
            .runtime
            .shared_state
            .shared_services()
            .metrics
            .ingress_observations();
        if reused {
            metrics.inc_upstream_connection_reused();
        } else {
            metrics.inc_upstream_connection_created();
        }
        if pingora_peer_protocol(peer) == PingoraUpstreamProtocol::Http2 {
            if reused {
                metrics.inc_h2_stream_reused();
            } else {
                metrics.inc_h2_connection_created();
            }
        }
        Ok(())
    }

    async fn request_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<bool> {
        let runtime = Arc::clone(&ctx.runtime);
        let state = runtime.shared_state.generation_state();
        let shared = runtime.shared_state.shared_services();
        let client_body_idle = runtime.runtime_config.policies.timeouts.client_body_idle;
        session
            .downstream_session
            .set_read_timeout(Some(client_body_idle));
        session
            .downstream_session
            .set_total_drain_timeout(Some(client_body_idle));
        let request_body_replayable = session.is_body_empty();
        let ingress_protocol = if session.downstream_session.is_http2() {
            IngressProtocol::Http2
        } else {
            IngressProtocol::Http1
        };
        let request = session.req_header();
        let validated = match validate_http_request_parts(
            &request.method,
            &request.uri,
            &request.headers,
            &state.resilience,
        ) {
            Ok(validated) => validated,
            Err((status, body, is_policy)) => {
                ctx.terminal_classification = Some(PingoraTerminalClassification::Error(
                    ProxyError::Bridge(BridgeError::InvalidHeader),
                ));
                shared
                    .metrics
                    .request_observations()
                    .inc_request_validation_reject();
                if is_policy {
                    shared.metrics.policy_observations().inc_policy_denied();
                }
                write_local_response(session, status, body, None, None).await?;
                return Ok(true);
            }
        };

        let Some(peer_address) = session
            .client_addr()
            .and_then(|address| address.as_inet())
            .copied()
        else {
            write_local_response(
                session,
                http::StatusCode::INTERNAL_SERVER_ERROR,
                b"internal proxy error\n",
                None,
                None,
            )
            .await?;
            return Ok(true);
        };
        let route_path = validated.route_path();
        let request_head = validated.head();
        let request_headers = &request.headers;
        let plugin_header_lookup =
            |name: &str| request_headers.get(name).map(http::HeaderValue::as_bytes);
        let request_service = EdgeRequestService::new(state, &shared.metrics);
        let execution = match request_service
            .execute_ingress_plugins(
                PluginRequestExecutionInput {
                    request: RequestExecutionInput {
                        method: request_head.method,
                        path: request_head.path,
                        route_path,
                        authority: request_head.authority,
                        peer_address,
                    },
                    request_id: ctx.request_id,
                    generation: runtime.generation,
                    ingress_protocol,
                    headers: Some(&plugin_header_lookup),
                    has_body: !request_body_replayable,
                    body_replayable: request_body_replayable,
                },
                &mut ctx.plugin_execution,
            )
            .await
        {
            Ok(execution) => execution,
            Err(RouteResolutionError::EmptyMethodOrPath) => {
                write_local_response(
                    session,
                    http::StatusCode::BAD_REQUEST,
                    b"invalid request\n",
                    None,
                    None,
                )
                .await?;
                return Ok(true);
            }
            Err(
                RouteResolutionError::NoRoute
                | RouteResolutionError::MissingUpstreamDisplayName
                | RouteResolutionError::MissingRouteRuntime,
            ) => {
                write_local_response(
                    session,
                    http::StatusCode::BAD_GATEWAY,
                    b"no route\n",
                    None,
                    None,
                )
                .await?;
                return Ok(true);
            }
        };
        let route = execution.route;
        let policy = execution.policy;
        // Brownout is route-independent resilience state; keep the gauge current
        // even on routes without plugins (single atomic store).
        shared
            .metrics
            .policy_observations()
            .set_brownout_active(state.resilience.brownout.is_active());
        let tunnel_mode = classify_tunnel(request_head.method, validated.websocket_tunnel);
        ctx.passthrough =
            route.runtime.plugin_plan.execution_class() == RouteExecutionClass::Passthrough;
        ctx.route = Some(route.clone());
        ctx.method = Some(validated.method.into_owned());
        ctx.path = Some(validated.path.into_owned());
        ctx.authority = validated.authority;
        ctx.content_length = validated.content_length;
        ctx.tunnel = tunnel_mode
            .is_tunnel()
            .then_some(PingoraTunnelState { mode: tunnel_mode });

        let (admission, mut plugin_mutations) = match execution.outcome {
            PluginRequestExecutionOutcome::Admitted {
                admission,
                mutations,
            } => (admission, mutations),
            PluginRequestExecutionOutcome::Rejected {
                rejection,
                observation,
            } => {
                let external_auth_timed_out = rejection.reason()
                    == PluginRejectionReason::ExternalAuthUnavailable
                    && rejection.status() == http::StatusCode::GATEWAY_TIMEOUT;
                match rejection.reason() {
                    PluginRejectionReason::ExternalAuthDenied => shared
                        .metrics
                        .policy_observations()
                        .inc_external_auth_denied(),
                    PluginRejectionReason::ExternalAuthUnavailable if external_auth_timed_out => {
                        shared
                            .metrics
                            .policy_observations()
                            .inc_external_auth_timeout();
                    }
                    PluginRejectionReason::ExternalAuthUnavailable => shared
                        .metrics
                        .policy_observations()
                        .inc_external_auth_error(),
                    _ => {}
                }
                ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                    observation.record_and_classify(&shared.metrics, external_auth_timed_out),
                ));
                write_plugin_rejection_response(session, &rejection).await?;
                return Ok(true);
            }
            PluginRequestExecutionOutcome::AlreadyExecuted => {
                ctx.terminal_classification = Some(PingoraTerminalClassification::Error(
                    ProxyError::RequestTransport(RequestFailure::PluginsAlreadyExecuted),
                ));
                write_local_response(
                    session,
                    http::StatusCode::INTERNAL_SERVER_ERROR,
                    b"internal proxy error\n",
                    None,
                    None,
                )
                .await?;
                return Ok(true);
            }
        };

        #[cfg(feature = "external-auth")]
        if let Some(external_auth) = route
            .runtime
            .plugin_plan
            .async_request_gate()
            .iter()
            .find_map(|plugin| match plugin {
                CompiledAsyncRequestPlugin::ExternalAuth(input) => Some(input.clone()),
                #[cfg(feature = "quota")]
                CompiledAsyncRequestPlugin::Quota(_) => None,
            })
        {
            let selected = self.select_backend(session, ctx)?;
            let backend_addr = selected.address.to_string();
            ctx.selected_backend = Some(selected);
            let method = ctx.method.clone().ok_or_else(|| {
                Error::explain(
                    InternalError,
                    "Pingora ingress request filter did not validate a method",
                )
            })?;
            let path = ctx.path.clone().ok_or_else(|| {
                Error::explain(
                    InternalError,
                    "Pingora ingress request filter did not validate a path",
                )
            })?;
            let started_at = shared
                .metrics
                .detailed_plugin_timing_enabled()
                .then(Instant::now);
            let decision = execute_compiled_external_auth(
                crate::runtime::connection::auth::ExternalAuthRequest {
                    method,
                    path,
                    authority: ctx.authority.clone(),
                    headers: std::borrow::Cow::Borrowed(request_headers),
                    upstream_name: route.upstream_name.to_string(),
                    backend_addr: Some(backend_addr),
                },
                &external_auth,
            )
            .await;
            shared
                .metrics
                .plugin_observations()
                .record_execution(PluginExecutionObservation {
                    kind: PluginKind::ExternalAuth,
                    phase: PluginPhase::AsyncRequestGate,
                    outcome: match &decision {
                        PluginRequestExecutionOutcome::Admitted { .. } => {
                            PluginExecutionOutcome::Continue
                        }
                        PluginRequestExecutionOutcome::Rejected { rejection, .. }
                            if rejection.reason() == PluginRejectionReason::ExternalAuthDenied =>
                        {
                            PluginExecutionOutcome::Reject
                        }
                        PluginRequestExecutionOutcome::Rejected { .. }
                        | PluginRequestExecutionOutcome::AlreadyExecuted => {
                            PluginExecutionOutcome::Fail
                        }
                    },
                    scoped_rate_limit_outcome: None,
                    async_duration: started_at.map(|started_at| started_at.elapsed()),
                });
            match decision {
                PluginRequestExecutionOutcome::Admitted { mutations, .. } => {
                    if let Some(mutations) = mutations
                        && !mutations.is_empty()
                    {
                        plugin_mutations
                            .get_or_insert_with(SmallVec::new)
                            .extend(mutations);
                    }
                    PluginTerminalObservation::record_external_auth_admitted(&shared.metrics);
                }
                PluginRequestExecutionOutcome::Rejected {
                    rejection,
                    observation,
                } => {
                    let external_auth_timed_out = rejection.reason()
                        == PluginRejectionReason::ExternalAuthUnavailable
                        && rejection.status() == http::StatusCode::GATEWAY_TIMEOUT;
                    ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                        observation.record_external_auth_rejection(
                            &shared.metrics,
                            external_auth_timed_out,
                        ),
                    ));
                    write_plugin_rejection_response(session, &rejection).await?;
                    return Ok(true);
                }
                PluginRequestExecutionOutcome::AlreadyExecuted => {
                    write_local_response(
                        session,
                        http::StatusCode::INTERNAL_SERVER_ERROR,
                        b"internal proxy error\n",
                        None,
                        None,
                    )
                    .await?;
                    return Ok(true);
                }
            }
        }
        if let Some(plugin_mutations) = plugin_mutations {
            ctx.auth_header_mutations = Some(
                plugin_mutations
                    .iter()
                    .map(pending_header_mutation)
                    .collect(),
            );
        }

        if let Some(response) = admission.rejection_response() {
            match admission {
                AdmissionPolicyDecision::Unauthorized(_) => {
                    ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                        AdmissionOutcomeClass::AuthDenied,
                    ));
                    shared.metrics.policy_observations().inc_policy_denied();
                }
                AdmissionPolicyDecision::RateLimited(_) => {
                    ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                        AdmissionOutcomeClass::RateLimited,
                    ));
                    shared
                        .metrics
                        .policy_observations()
                        .inc_request_rate_limited()
                }
                AdmissionPolicyDecision::Overloaded(_) => {
                    ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                        AdmissionOutcomeClass::OverloadShed { reason: None },
                    ));
                }
                AdmissionPolicyDecision::AdmitReady => {}
            }
            write_local_response(
                session,
                response.status,
                response.body,
                response.www_authenticate,
                response.retry_after_seconds,
            )
            .await?;
            return Ok(true);
        }

        let max_request_body_bytes = runtime
            .runtime_config
            .policies
            .transport
            .max_request_body_bytes;
        if checked_request_body_ingress(
            RequestBodyGuardrailConfig {
                idle_timeout: client_body_idle,
                total_timeout: runtime
                    .runtime_config
                    .policies
                    .timeouts
                    .backend_total_request,
                max_body_bytes: max_request_body_bytes,
                max_buffered_bytes: usize::MAX,
            },
            RequestBodyGuardrailInput {
                elapsed: Duration::ZERO,
                idle_for: Duration::ZERO,
                bytes_received: 0,
                buffered_bytes: 0,
                next_chunk_bytes: 0,
                declared_content_length: ctx.content_length,
                exempt_from_body_size_cap: ctx.tunnel.is_some(),
            },
        )
        .is_err()
        {
            write_local_response(
                session,
                http::StatusCode::PAYLOAD_TOO_LARGE,
                REQUEST_BODY_TOO_LARGE_BODY,
                None,
                None,
            )
            .await?;
            return Ok(true);
        }

        let route_id = route.route_id;
        let upstream_id = route.upstream_id;
        match acquire_pingora_admission_permits(state, route_id, upstream_id) {
            Ok(permits) => ctx._admission_permits = Some(permits),
            Err(overload) => {
                ctx.terminal_classification = Some(PingoraTerminalClassification::Admission(
                    AdmissionOutcomeClass::OverloadShed {
                        reason: Some(pingora_overload_metrics_reason(overload.reason)),
                    },
                ));
                write_local_response(
                    session,
                    overload.status,
                    overload.body,
                    None,
                    Some(overload.retry_after_seconds),
                )
                .await?;
                return Ok(true);
            }
        }

        #[cfg(feature = "response-compression")]
        if !route.runtime.plugin_plan.response_policy().is_empty() {
            session.upstream_compression.adjust_level(0);
            session
                .upstream_compression
                .adjust_algorithm_level(Algorithm::Gzip, RESPONSE_GZIP_LEVEL);
        }
        ctx.policy = Some(policy);
        ctx.request_body_replayable = request_body_replayable;
        Ok(false)
    }

    #[cfg(feature = "response-cache")]
    fn request_cache_filter(&self, session: &mut Session, ctx: &mut Self::CTX) -> Result<()> {
        if ctx.passthrough {
            return Ok(());
        }
        let (Some(cache), Some(method), Some(path)) = (
            self.runtime.response_cache(),
            ctx.method.as_deref(),
            ctx.path.as_deref(),
        ) else {
            return Ok(());
        };
        let Some(route) = ctx.route.as_ref() else {
            return Error::e_explain(
                InternalError,
                "Pingora ingress cache lookup is missing its resolved route",
            );
        };
        let plugin_plan = route.runtime.plugin_plan.as_ref();
        let Some(compiled_cache) = plugin_plan.response_cache() else {
            return Ok(());
        };
        let (is_upgrade, is_tunnel) = ctx
            .tunnel
            .map_or((false, false), |tunnel| tunnel_cache_flags(tunnel.mode));
        let has_body = !session.is_body_empty();
        let peer_address = session
            .client_addr()
            .and_then(|address| address.as_inet())
            .copied()
            .unwrap_or_else(|| ([0, 0, 0, 0], 0).into());
        let ingress_protocol = if session.downstream_session.is_http2() {
            IngressProtocol::Http2
        } else {
            IngressProtocol::Http1
        };
        let request_headers = &session.req_header().headers;
        let request_header = |name: &str| ctx.policy_header(request_headers, name);
        let representation = process_cache_lookup(CacheLookupProcessingInput {
            metrics: &ctx.runtime.shared_state.shared_services().metrics,
            plugin_plan,
            plugin_request: PluginRequestView {
                request_id: ctx.request_id,
                generation: plugin_plan.generation(),
                worker_slot: ctx.worker_slot(),
                runtime_route_id: route.route_id,
                route_id: Some(route.upstream_name.as_ref()),
                upstream_name: route.upstream_name.as_ref(),
                method,
                path,
                authority: ctx.authority.as_deref(),
                peer_address,
                headers: Some(&request_header),
                has_body,
                body_replayable: ctx.request_body_replayable,
                ingress_protocol,
            },
            headers: request_headers,
            is_upgrade,
            is_tunnel,
        });
        let Ok(representation) = representation else {
            ctx.runtime
                .shared_state
                .shared_services()
                .metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::Bypass);
            ctx.response_cache_bypass_recorded = true;
            return Ok(());
        };
        cache.enable(&mut session.cache, compiled_cache.max_object_bytes());
        ctx.response_cache_representation = Some(representation);
        Ok(())
    }

    #[cfg(feature = "response-cache")]
    fn cache_key_callback(&self, session: &Session, ctx: &mut Self::CTX) -> Result<CacheKey> {
        let representation = ctx.response_cache_representation.ok_or_else(|| {
            Error::explain(InternalError, "response cache representation is missing")
        })?;
        let authority = ctx
            .authority
            .as_deref()
            .ok_or_else(|| Error::explain(InternalError, "response cache authority is missing"))?;
        let path = ctx.path.as_deref().ok_or_else(|| {
            Error::explain(InternalError, "response cache request target is missing")
        })?;
        let compiled_cache = ctx
            .route
            .as_ref()
            .and_then(|route| route.runtime.plugin_plan.response_cache())
            .ok_or_else(|| Error::explain(InternalError, "response cache plugin is missing"))?;
        let accept_encoding = session
            .req_header()
            .headers
            .get_all(http::header::ACCEPT_ENCODING)
            .iter()
            .map(|value| value.to_str())
            .collect::<std::result::Result<Vec<_>, _>>()
            .map_err(|error| {
                Error::because(
                    InternalError,
                    "response cache Accept-Encoding is invalid",
                    error,
                )
            })?
            .join(",");
        compiled_cache
            .key(ResponseCacheKeyParts {
                scheme: "https",
                authority,
                path_and_query: path,
                representation,
                accept_encoding: (!accept_encoding.is_empty()).then_some(accept_encoding.as_str()),
            })
            .map(|primary| CacheKey::new(primary, ""))
            .ok_or_else(|| Error::explain(InternalError, "response cache key is invalid"))
    }

    #[cfg(feature = "response-cache")]
    fn response_cache_filter(
        &self,
        session: &Session,
        response: &ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<RespCacheable> {
        if ctx.passthrough {
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "impulse_passthrough",
            )));
        }
        let processed = match ctx.response_processing.clone() {
            Some(processed) => processed,
            None => Self::process_response_head(session, response, ctx)?,
        };
        let CachePluginFillDecision::Store {
            stored_at,
            fresh_until,
        } = processed.cache
        else {
            ctx.runtime
                .shared_state
                .shared_services()
                .metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::Rejection);
            return Ok(RespCacheable::Uncacheable(NoCacheReason::Custom(
                "impulse_policy",
            )));
        };
        let normalized = build_response_header(response.status, &processed.headers)?;
        Ok(RespCacheable::Cacheable(CacheMeta::new(
            fresh_until,
            stored_at,
            0,
            0,
            normalized,
        )))
    }

    async fn request_body_filter(
        &self,
        session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let now = Instant::now();
        let timeouts = &ctx.runtime.runtime_config.policies.timeouts;
        let timeout = evaluate_request_body_timeouts(
            RequestBodyGuardrailConfig {
                idle_timeout: timeouts.client_body_idle,
                total_timeout: timeouts.backend_total_request,
                max_body_bytes: usize::MAX,
                max_buffered_bytes: usize::MAX,
            },
            RequestBodyGuardrailInput {
                elapsed: ctx.started_at.elapsed(),
                idle_for: now.saturating_duration_since(ctx.request_body_last_progress_at),
                bytes_received: ctx.body_bytes_received,
                buffered_bytes: 0,
                next_chunk_bytes: body.as_ref().map_or(0, Bytes::len),
                declared_content_length: ctx.content_length,
                exempt_from_body_size_cap: ctx.tunnel.is_some(),
            },
        );
        if let RequestBodyGuardrailDecision::Timeout { kind } = timeout {
            ctx.terminal_classification =
                Some(PingoraTerminalClassification::Error(ProxyError::Timeout));
            let detail = match kind {
                BodyTimeoutKind::Idle => "request body idle timeout",
                BodyTimeoutKind::Total => "request body total timeout",
            };
            write_error_response(
                session,
                http::StatusCode::REQUEST_TIMEOUT,
                Bytes::from(format!("{detail}\n")),
            )
            .await?;
            return Error::e_explain(HTTPStatus(408), detail);
        }
        let max_request_body_bytes = ctx
            .runtime
            .runtime_config
            .policies
            .transport
            .max_request_body_bytes;
        let next = checked_request_body_ingress(
            RequestBodyGuardrailConfig {
                idle_timeout: timeouts.client_body_idle,
                total_timeout: timeouts.backend_total_request,
                max_body_bytes: max_request_body_bytes,
                max_buffered_bytes: usize::MAX,
            },
            RequestBodyGuardrailInput {
                elapsed: Duration::ZERO,
                idle_for: Duration::ZERO,
                bytes_received: ctx.body_bytes_received,
                buffered_bytes: 0,
                next_chunk_bytes: body.as_ref().map_or(0, Bytes::len),
                declared_content_length: ctx.content_length,
                exempt_from_body_size_cap: ctx.tunnel.is_some(),
            },
        );
        match next {
            Ok(next) => {
                ctx.body_bytes_received = next.bytes_received;
                if body.as_ref().is_some_and(|body| !body.is_empty()) {
                    ctx.request_body_last_progress_at = now;
                }
                Ok(())
            }
            Err(_) => {
                write_error_response(
                    session,
                    http::StatusCode::PAYLOAD_TOO_LARGE,
                    Bytes::from_static(REQUEST_BODY_TOO_LARGE_BODY),
                )
                .await?;
                Error::e_explain(HTTPStatus(413), "request body too large")
            }
        }
    }

    async fn upstream_peer(
        &self,
        session: &mut Session,
        ctx: &mut Self::CTX,
    ) -> Result<Box<HttpPeer>> {
        if ctx.retry_backend.is_some() || ctx.selected_backend.is_none() {
            ctx.selected_backend = Some(self.select_backend(session, ctx)?);
        }
        let backend_addr = ctx
            .selected_backend
            .as_ref()
            .ok_or_else(|| Error::explain(InternalError, "backend selection is missing"))?
            .address
            .clone();
        let mut peer = ctx
            .runtime
            .shared_state
            .shared_services()
            .transport_pool
            .pingora_proxy_peer(&backend_addr)
            .map_err(|error| {
                Error::because(InternalError, "backend peer creation failed", error)
            })?;
        if let Some(tunnel) = ctx.tunnel {
            configure_tunnel_peer(tunnel.mode, &mut peer);
        }
        let body_idle = ctx
            .runtime
            .runtime_config
            .policies
            .timeouts
            .backend_body_idle;
        peer.options.read_timeout = Some(
            peer.options
                .read_timeout
                .map_or(body_idle, |timeout| timeout.min(body_idle)),
        );
        Ok(Box::new(peer))
    }

    fn fail_to_connect(
        &self,
        _session: &mut Session,
        peer: &HttpPeer,
        ctx: &mut Self::CTX,
        error: Box<Error>,
    ) -> Box<Error> {
        ctx.runtime
            .shared_state
            .shared_services()
            .metrics
            .ingress_observations()
            .inc_upstream_connection_rejected();
        let protocol = pingora_peer_protocol(peer);
        observe_h2_session_error(ctx, error.as_ref(), protocol);
        handle_pingora_proxy_failure(ctx, error, protocol, false, true)
    }

    fn error_while_proxy(
        &self,
        peer: &HttpPeer,
        session: &mut Session,
        error: Box<Error>,
        ctx: &mut Self::CTX,
        reused: bool,
    ) -> Box<Error> {
        ctx.runtime
            .shared_state
            .shared_services()
            .metrics
            .ingress_observations()
            .inc_upstream_connection_closed();
        let protocol = pingora_peer_protocol(peer);
        observe_h2_session_error(ctx, error.as_ref(), protocol);
        handle_pingora_proxy_failure(
            ctx,
            error,
            protocol,
            reused,
            session.response_written().is_none(),
        )
    }

    async fn fail_to_proxy(
        &self,
        session: &mut Session,
        error: &Error,
        ctx: &mut Self::CTX,
    ) -> FailToProxy {
        if let Some(response) = session.response_written() {
            return FailToProxy {
                error_code: response.status.as_u16(),
                can_reuse_downstream: false,
            };
        }

        if error.esource() == &ErrorSource::Downstream
            && matches!(
                error.etype(),
                ErrorType::ReadError | ErrorType::WriteError | ErrorType::ConnectionClosed
            )
        {
            return FailToProxy {
                error_code: 0,
                can_reuse_downstream: false,
            };
        }

        if error.esource() != &ErrorSource::Downstream
            && !matches!(error.etype(), ErrorType::HTTPStatus(_))
        {
            let classified = match ctx.terminal_classification.as_ref() {
                Some(PingoraTerminalClassification::Error(proxy_error)) => {
                    classify_upstream_proxy_error(proxy_error)
                }
                _ if error.esource() == &ErrorSource::Upstream => {
                    let proxy_error =
                        classify_pingora_proxy_error(error, PingoraUpstreamProtocol::Http1, false);
                    classify_upstream_proxy_error(&proxy_error)
                }
                _ => None,
            };
            if let Some(classified) = classified {
                let (status, body) = upstream_failure_response(classified.kind);
                if let Err(write_error) =
                    write_downstream_response(session, status, &[], body, None).await
                {
                    log::debug!(
                        "failed to write canonical upstream failure response: {write_error}"
                    );
                }
                return FailToProxy {
                    error_code: status.as_u16(),
                    can_reuse_downstream: false,
                };
            }
        }

        let code = match error.etype() {
            ErrorType::HTTPStatus(code) => *code,
            _ => match error.esource() {
                ErrorSource::Upstream => 502,
                ErrorSource::Downstream => 400,
                ErrorSource::Internal | ErrorSource::Unset => 500,
            },
        };
        if code > 0 {
            let _ = session.respond_error(code).await;
        }
        FailToProxy {
            error_code: code,
            can_reuse_downstream: false,
        }
    }

    async fn upstream_request_filter(
        &self,
        session: &mut Session,
        upstream_request: &mut RequestHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let policy = ctx.policy.as_ref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress request filter did not resolve request policy",
            )
        })?;
        let selected = ctx.selected_backend.as_ref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress upstream peer did not select a backend",
            )
        })?;
        let endpoint = &selected.transport_identity;
        let client_addr = session
            .client_addr()
            .and_then(|address| address.as_inet())
            .copied()
            .ok_or_else(|| {
                Error::explain(InternalError, "Pingora ingress client address is missing")
            })?;
        let policy_headers = &upstream_request.headers;
        let traceparent = policy_headers
            .get("traceparent")
            .and_then(|value| value.to_str().ok());
        let target = crate::runtime::subsystem_mapping::bridge_request_target(
            endpoint,
            &policy.host_policy,
            &policy.forwarded_header_policy,
        );
        let auth_header_mutations = ctx.auth_header_mutations.as_ref().map(|mutations| {
            mutations
                .iter()
                .map(|mutation| match mutation {
                    PendingHeaderMutation::Upsert { name, value } => {
                        impulse_bridge::request::RequestHeaderMutationRef {
                            name: name.as_slice(),
                            value: Some(value.as_slice()),
                        }
                    }
                    PendingHeaderMutation::Remove { name } => {
                        impulse_bridge::request::RequestHeaderMutationRef {
                            name: name.as_slice(),
                            value: None,
                        }
                    }
                })
                .collect::<SmallVec<[_; 4]>>()
        });
        let mut header_overlay = impulse_bridge::request::RequestPolicyHeaderMutationOverlay::new();
        impulse_bridge::request::apply_request_policy_header_mutations(
            impulse_bridge::request::RequestPolicyHeaderInput {
                target,
                authority: ctx.authority.as_deref(),
                headers: policy_headers,
                policy_header_mutations: auth_header_mutations.as_deref().unwrap_or_default(),
                trace: impulse_bridge::request::RequestTraceContext {
                    request_id: ctx.request_id,
                    traceparent,
                    trace_id: None,
                    span_id: None,
                },
                forwarded: impulse_bridge::request::RequestForwardedContext { client_addr },
                include_host_header: true,
                preserve_upgrade: false,
            },
            |name, value| {
                header_overlay.push((name, value));
                Ok::<_, std::convert::Infallible>(())
            },
        )
        .map_err(|error| match error {
            impulse_bridge::request::RequestPolicyHeaderMutationError::Policy(error) => {
                Error::because(
                    InternalError,
                    "upstream request policy mutation failed",
                    error,
                )
            }
            impulse_bridge::request::RequestPolicyHeaderMutationError::Apply(never) => {
                match never {}
            }
        })?;
        for (name, value) in header_overlay {
            match value {
                Some(value) => {
                    upstream_request.insert_header(name, value)?;
                }
                None => {
                    upstream_request.remove_header(&name);
                }
            }
        }
        Ok(())
    }

    async fn adjust_upstream_modules(
        &self,
        session: &mut Session,
        upstream_response: &ResponseHeader,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        if ctx.passthrough || upstream_response.status.is_informational() {
            return Ok(());
        }
        ctx.response_content_length = upstream_response
            .headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|value| value.to_str().ok())
            .and_then(|value| value.parse::<usize>().ok());
        let has_response_plugins = ctx.route.as_ref().is_some_and(|route| {
            !route.runtime.plugin_plan.cache_policy().is_empty()
                || !route.runtime.plugin_plan.response_policy().is_empty()
        });
        if !has_response_plugins {
            return Ok(());
        }
        let processed = Self::process_response_head(session, upstream_response, ctx)?;
        #[cfg(feature = "response-compression")]
        if ctx
            .route
            .as_ref()
            .is_some_and(|route| !route.runtime.plugin_plan.response_policy().is_empty())
        {
            ctx.runtime
                .shared_state
                .shared_services()
                .metrics
                .ingress_observations()
                .record_response_compression_outcome(processed.compression.action);
            session.upstream_compression.adjust_level(0);
            if matches!(
                processed.compression.action,
                ResponseCompressionAction::Gzip
            ) {
                session
                    .upstream_compression
                    .adjust_algorithm_level(Algorithm::Gzip, RESPONSE_GZIP_LEVEL);
            }
        }
        ctx.response_processing = Some(processed);
        Ok(())
    }

    async fn upstream_response_filter(
        &self,
        session: &mut Session,
        upstream_response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let now = Instant::now();
        let timeouts = &ctx.runtime.runtime_config.policies.timeouts;
        let backend_total_request = timeouts.backend_total_request;
        let backend_body_idle = timeouts.backend_body_idle;
        let backend_body_total = timeouts.backend_body_total;
        if ctx
            .selected_backend
            .as_ref()
            .is_some_and(|selected| selected.selected_at.elapsed() >= backend_total_request)
        {
            ctx.terminal_classification =
                Some(PingoraTerminalClassification::Error(ProxyError::Timeout));
            return Error::e_explain(HTTPStatus(504), "upstream request total timeout");
        }
        let method = ctx.method.as_deref().ok_or_else(|| {
            Error::explain(
                InternalError,
                "Pingora ingress request filter did not validate a method",
            )
        })?;
        let tunnel_response = ctx.tunnel_response_established(method, upstream_response.status);
        let content_length = ctx.response_content_length.or_else(|| {
            upstream_response
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<usize>().ok())
        });
        // Every route class, including passthrough, goes through response head
        // processing: it normalizes the response headers (hop-by-hop headers, and
        // `alt-svc` on HTTP/1), which Pingora does not do for responses. For an
        // empty plugin plan this does no cache or compression work.
        let current_response = Self::process_response_head(session, upstream_response, ctx)?;
        let mut processed = ctx
            .response_processing
            .clone()
            .unwrap_or_else(|| current_response.clone());
        processed.headers = current_response.headers;
        if upstream_response.status != http::StatusCode::NOT_MODIFIED {
            ctx.response_processing = Some(processed.clone());
        }
        let body_suppressed = !processed.body_forwarding_enabled;
        let max_response_body_bytes = ctx
            .runtime
            .runtime_config
            .policies
            .transport
            .max_response_body_bytes;
        if checked_response_body_guardrails(
            ResponseBodyGuardrailConfig {
                idle_timeout: backend_body_idle,
                total_timeout: backend_body_total,
                max_body_bytes: max_response_body_bytes,
                unknown_length_prebuffer_bytes: max_response_body_bytes,
                chunk_bytes: usize::MAX,
            },
            ResponseBodyGuardrailInput {
                elapsed: Duration::ZERO,
                idle_for: Duration::ZERO,
                bytes_received: 0,
                prebuffered_bytes: 0,
                next_chunk_bytes: 0,
                declared_content_length: content_length,
                headers_emitted: false,
                progressive_emission_allowed: !processed.emit_end_stream_on_headers,
                body_forwarding_enabled: !body_suppressed,
                exempt_from_body_size_cap: tunnel_response,
            },
        )
        .is_err()
        {
            ctx.terminal_classification =
                Some(PingoraTerminalClassification::Error(ProxyError::Pool(
                    PoolError::BackendOverloaded("response body limit exceeded".into()),
                )));
            write_error_response(
                session,
                http::StatusCode::SERVICE_UNAVAILABLE,
                Bytes::from_static(RESPONSE_BODY_TOO_LARGE_BODY),
            )
            .await?;
            return Error::e_explain(HTTPStatus(503), "upstream response body too large");
        }

        let routing = &ctx.runtime.runtime_config.observability.routing;
        let route = ctx.route.as_ref();
        let load_balancer = route.and_then(|route| {
            ctx.runtime
                .runtime_config
                .upstreams
                .get(route.upstream_name.as_ref())
                .map(|upstream| upstream.load_balancing.strategy.canonical_name())
        });
        apply_route_decision_header(
            &mut processed.headers,
            RouteDecisionHeader {
                enabled: routing.enabled,
                expose_header: routing.expose_header,
                header_name: &routing.header_name,
                include_reason: routing.include_reason,
                upstream_name: route.map(|route| route.upstream_name.as_ref()),
                route_path_len: route.map(|route| route.matched_path_len),
                route_host_specific: route.map(|route| route.host_specific),
                route_reason: route.map(|route| &route.reason),
                backend_lb: load_balancer,
            },
        );
        apply_normalized_response_headers(upstream_response, &processed.headers)?;
        ctx.response_body_bytes_received = 0;
        ctx.response_body_started_at = Some(now);
        ctx.response_body_last_progress_at = Some(now);
        ctx.response_body_suppressed = body_suppressed;
        ctx.response_body_limit_exempt = tunnel_response;
        ctx.response_content_length = content_length;
        Ok(())
    }

    async fn response_filter(
        &self,
        _session: &mut Session,
        response: &mut ResponseHeader,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        match ctx.tunnel.map(|tunnel| tunnel.mode) {
            Some(TunnelMode::Websocket)
                if response.status == http::StatusCode::SWITCHING_PROTOCOLS =>
            {
                response.insert_header(http::header::CONNECTION, "upgrade")?;
                response.insert_header(http::header::UPGRADE, "websocket")?;
            }
            Some(TunnelMode::Websocket | TunnelMode::Connect | TunnelMode::None) | None => {}
        }
        Ok(())
    }

    fn upstream_response_body_filter(
        &self,
        _session: &mut Session,
        body: &mut Option<Bytes>,
        _end_of_stream: bool,
        ctx: &mut Self::CTX,
    ) -> Result<Option<Duration>> {
        if ctx.response_body_suppressed {
            *body = None;
            return Ok(None);
        }

        let now = Instant::now();
        let timeouts = &ctx.runtime.runtime_config.policies.timeouts;
        if ctx.selected_backend.as_ref().is_some_and(|selected| {
            selected.selected_at.elapsed() >= timeouts.backend_total_request
        }) {
            *body = None;
            ctx.terminal_classification =
                Some(PingoraTerminalClassification::Error(ProxyError::Timeout));
            return Error::e_explain(HTTPStatus(504), "upstream request total timeout");
        }
        let response_started_at = ctx.response_body_started_at.ok_or_else(|| {
            Error::explain(
                InternalError,
                "upstream response body started without headers",
            )
        })?;
        let response_last_progress_at = ctx.response_body_last_progress_at.ok_or_else(|| {
            Error::explain(InternalError, "upstream response body progress is missing")
        })?;
        let response_elapsed = now.saturating_duration_since(response_started_at);
        if response_elapsed >= timeouts.backend_body_total {
            *body = None;
            ctx.terminal_classification =
                Some(PingoraTerminalClassification::Error(ProxyError::Timeout));
            return Error::e_explain(HTTPStatus(504), "upstream response body total timeout");
        }
        let next = checked_response_body_guardrails(
            ResponseBodyGuardrailConfig {
                idle_timeout: timeouts.backend_body_idle,
                total_timeout: timeouts.backend_body_total,
                max_body_bytes: ctx
                    .runtime
                    .runtime_config
                    .policies
                    .transport
                    .max_response_body_bytes,
                unknown_length_prebuffer_bytes: usize::MAX,
                chunk_bytes: usize::MAX,
            },
            ResponseBodyGuardrailInput {
                elapsed: response_elapsed,
                idle_for: now.saturating_duration_since(response_last_progress_at),
                bytes_received: ctx.response_body_bytes_received,
                prebuffered_bytes: 0,
                next_chunk_bytes: body.as_ref().map_or(0, Bytes::len),
                declared_content_length: ctx.response_content_length,
                headers_emitted: true,
                progressive_emission_allowed: true,
                body_forwarding_enabled: true,
                exempt_from_body_size_cap: ctx.response_body_limit_exempt,
            },
        );
        match next {
            Ok(next) => {
                ctx.response_body_bytes_received = next.next_state.bytes_received;
                if body.as_ref().is_some_and(|body| !body.is_empty()) {
                    ctx.response_body_last_progress_at = Some(now);
                }
                Ok(None)
            }
            Err(ResponseBodyGuardrailDecision::Timeout { kind }) => {
                *body = None;
                ctx.terminal_classification =
                    Some(PingoraTerminalClassification::Error(ProxyError::Timeout));
                let detail = match kind {
                    BodyTimeoutKind::Idle => "upstream response body idle timeout",
                    BodyTimeoutKind::Total => "upstream response body total timeout",
                };
                Error::e_explain(HTTPStatus(504), detail)
            }
            Err(_) => {
                *body = None;
                ctx.terminal_classification =
                    Some(PingoraTerminalClassification::Error(ProxyError::Pool(
                        PoolError::BackendOverloaded("response body limit exceeded".into()),
                    )));
                Error::e_explain(HTTPStatus(503), "upstream response body too large")
            }
        }
    }

    fn upstream_response_trailer_filter(
        &self,
        _session: &mut Session,
        upstream_trailers: &mut http::HeaderMap,
        ctx: &mut Self::CTX,
    ) -> Result<()> {
        let normalized = normalize_response_trailers(
            upstream_trailers,
            pingora_response_constraints(ctx.response_body_limit_exempt),
        );
        upstream_trailers.clear();
        for trailer in normalized {
            upstream_trailers.append(trailer.name, trailer.value);
        }
        Ok(())
    }

    async fn logging(&self, session: &mut Session, error: Option<&Error>, ctx: &mut Self::CTX) {
        if !ctx.completion.complete() {
            return;
        }
        ctx.release_admission_permits();

        let status = session.response_written().map(|response| response.status);
        let should_log_access = status.is_some_and(|status| status.as_u16() >= 400)
            || error.is_some()
            || matches!(
                ctx.terminal_classification.as_ref(),
                Some(PingoraTerminalClassification::Error(_))
            )
            || ctx
                .runtime
                .startup
                .log_config
                .access
                .should_log_success(ctx.request_id);
        if let Some(selected) = ctx.selected_backend.as_mut() {
            selected.finish_status = status.map(|status| status.as_u16());
        }
        if ctx.terminal_classification.is_none()
            && let Some(status) = status
        {
            record_pingora_backend_response(ctx, status);
        }
        let route = ctx
            .route
            .as_ref()
            .map_or(RouteOutcomeTarget::UNROUTED, |route| RouteOutcomeTarget {
                route: route.upstream_name.as_ref(),
            });
        let backend = ctx
            .selected_backend
            .as_ref()
            .map(|selected| BackendOutcomeTarget {
                upstream: route.route,
                backend_addr: Some(selected.address.as_ref()),
                backend_index: Some(selected.index),
            });
        let metrics = &ctx.runtime.shared_state.shared_services().metrics;
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let passthrough = ctx.route.as_ref().is_some_and(|route| {
            route.runtime.plugin_plan.execution_class() == RouteExecutionClass::Passthrough
        });
        #[cfg(feature = "response-cache")]
        if !passthrough {
            match session.cache.phase() {
                CachePhase::Hit | CachePhase::Revalidated => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Hit);
                }
                CachePhase::Miss => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Miss);
                }
                CachePhase::Expired => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Expiry);
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Miss);
                }
                CachePhase::Stale | CachePhase::StaleUpdating => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Expiry);
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Hit);
                }
                CachePhase::Bypass if !ctx.response_cache_bypass_recorded => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Bypass);
                }
                CachePhase::Disabled(_)
                | CachePhase::Uninit
                | CachePhase::CacheKey
                | CachePhase::Bypass
                | CachePhase::RevalidatedNoCache(_) => {}
            }
        }
        #[cfg(feature = "response-cache")]
        if !passthrough && session.cache.lock_duration().is_some() {
            metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::LockWait);
        }
        #[cfg(feature = "response-compression")]
        if !passthrough
            && let Some(("gzip", input, output, _duration)) =
                session.upstream_compression.get_info()
        {
            metrics
                .ingress_observations()
                .add_response_compression_bytes(input, output);
        }
        match (&ctx.terminal_classification, status) {
            (Some(PingoraTerminalClassification::Admission(outcome)), Some(status)) => {
                let _ = observe_admission_outcome(
                    metrics,
                    route,
                    backend,
                    ctx.started_at.elapsed(),
                    status,
                    *outcome,
                );
            }
            (Some(PingoraTerminalClassification::Error(proxy_error)), status) => {
                let _ = observe_proxy_error_outcome(
                    metrics,
                    route,
                    backend,
                    ctx.started_at.elapsed(),
                    status,
                    proxy_error,
                    None,
                );
            }
            (None, Some(status)) => {
                let _ = observe_status_outcome(
                    metrics,
                    route,
                    backend,
                    ctx.started_at.elapsed(),
                    status,
                );
            }
            (None, None) => {
                let proxy_error = error.map_or_else(
                    || {
                        ProxyError::RequestTransport(
                            RequestFailure::RequestCompletedWithoutResponse,
                        )
                    },
                    |error| ProxyError::Transport(error.to_string()),
                );
                let _ = observe_proxy_error_outcome(
                    metrics,
                    route,
                    backend,
                    ctx.started_at.elapsed(),
                    None,
                    &proxy_error,
                    None,
                );
            }
            (Some(PingoraTerminalClassification::Admission(_)), None) => {
                let proxy_error =
                    ProxyError::RequestTransport(RequestFailure::AdmissionResponseNotDelivered);
                let _ = observe_proxy_error_outcome(
                    metrics,
                    route,
                    backend,
                    ctx.started_at.elapsed(),
                    None,
                    &proxy_error,
                    None,
                );
            }
        }

        let routing_transparency = &ctx.runtime.runtime_config.observability.routing;
        if let Some(route) = ctx.route.as_ref() {
            let load_balancer = ctx
                .runtime
                .runtime_config
                .upstreams
                .get(route.upstream_name.as_ref())
                .map(|upstream| upstream.load_balancing.strategy.canonical_name());
            observe_route_decision(
                routing_transparency.enabled,
                ctx.request_id,
                Some(route.upstream_name.as_ref()),
                Some(route.matched_path_len),
                Some(route.host_specific),
                Some(&route.reason),
                load_balancer,
                routing_transparency.include_reason,
            );
        }

        if should_log_access {
            log::info!(
                "request_id={} method={} path={} status={} backend={} upstream={} latency_ms={} retries={} error={}",
                ctx.request_id,
                ctx.method.as_deref().unwrap_or("-"),
                request_path_for_telemetry(ctx.path.as_deref().unwrap_or("-")),
                status.map_or(0, |status| status.as_u16()),
                ctx.selected_backend
                    .as_ref()
                    .map_or("-", |selected| selected.address.as_ref()),
                route.route,
                ctx.started_at.elapsed().as_millis(),
                ctx.retry_count,
                AccessLogError(error),
            );
        }
        ctx.selected_backend.take();
    }
}

fn observe_h2_session_error(
    ctx: &PingoraRequestContext,
    error: &Error,
    protocol: PingoraUpstreamProtocol,
) {
    if protocol != PingoraUpstreamProtocol::Http2 {
        return;
    }
    let Some(error) = error.root_cause().downcast_ref::<h2::Error>() else {
        return;
    };
    let metrics = ctx
        .runtime
        .shared_state
        .shared_services()
        .metrics
        .ingress_observations();
    if error.is_go_away() {
        metrics.inc_h2_goaway();
    }
    if error.is_reset() {
        metrics.inc_h2_stream_reset();
        if error.reason() == Some(h2::Reason::REFUSED_STREAM) {
            metrics.inc_h2_capacity_saturation();
        }
    }
}

fn handle_pingora_proxy_failure(
    ctx: &mut PingoraRequestContext,
    mut error: Box<Error>,
    protocol: PingoraUpstreamProtocol,
    reused: bool,
    retry_safe: bool,
) -> Box<Error> {
    let Some(selected) = ctx.selected_backend.as_mut() else {
        error.set_retry(false);
        return error;
    };
    if selected.failure_handled {
        error.set_retry(false);
        return error;
    }
    selected.failure_handled = true;
    let timeouts = &ctx.runtime.runtime_config.policies.timeouts;
    let backend_response_timeout_elapsed = match (
        ctx.selected_backend.as_ref(),
        ctx.response_body_started_at,
        ctx.response_body_last_progress_at,
    ) {
        (Some(selected), None, _) => selected.selected_at.elapsed() >= timeouts.backend_request,
        (Some(_), Some(started_at), Some(last_progress_at)) => {
            started_at.elapsed() >= timeouts.backend_body_total
                || last_progress_at.elapsed() >= timeouts.backend_body_idle
        }
        _ => false,
    };
    let proxy_error = classify_pingora_proxy_error(&error, protocol, reused);
    if let Some(selected) = ctx.selected_backend.as_mut() {
        selected.finish_status = classify_upstream_proxy_error(&proxy_error)
            .map(|classified| upstream_failure_response(classified.kind).0.as_u16())
            .or(Some(http::StatusCode::BAD_GATEWAY.as_u16()));
    }
    record_passive_health_failure_unless_downstream(
        &error,
        backend_response_timeout_elapsed,
        || {
            let health_error = if backend_response_timeout_elapsed {
                &ProxyError::Timeout
            } else {
                &proxy_error
            };
            record_pingora_backend_failure(ctx, health_error);
        },
    );

    let Some(selected) = ctx.selected_backend.as_ref() else {
        error.set_retry(false);
        return error;
    };
    let Some(route) = ctx.route.as_ref() else {
        error.set_retry(false);
        return error;
    };
    let route_runtime = route.runtime.clone();
    let metrics = ctx.runtime.shared_state.shared_services().metrics.as_ref();
    let selection = ForwardingSelectionService::select_backend_excluding(
        &route_runtime.selector,
        &ctx.runtime
            .shared_state
            .generation_state()
            .backend_endpoints_by_id,
        BackendSelectionInput::new(
            ctx.runtime.generation,
            ctx.lb_key.as_deref().unwrap_or_default(),
            &[selected.id],
            false,
        )
        .with_worker_slot(ctx.worker_slot()),
        metrics,
    );
    let (retry_backend, retry_transport_identity, alternate_failure) = match selection {
        Ok(Some(BackendCandidate {
            id,
            index,
            transport_identity,
            ..
        })) => (Some((id, index)), Some(transport_identity), None),
        Ok(None) => {
            if route_runtime.selector.has_available_backend() {
                (
                    None,
                    None,
                    Some(AlternateBackendFailureReason::OnlyExcludedBackendsHealthy),
                )
            } else {
                (
                    None,
                    None,
                    Some(AlternateBackendFailureReason::NoHealthyBackends),
                )
            }
        }
        Err(_) => (
            None,
            None,
            Some(AlternateBackendFailureReason::PoolUnavailable),
        ),
    };
    let retry = RetryCoordinator::new(
        ctx.method.as_deref().is_some_and(is_idempotent_method),
        ctx.request_body_replayable && retry_safe,
    );
    let decision = retry.retry_after_error(
        &proxy_error,
        ctx.retry_count,
        route.route_id,
        route_runtime.retry_policy.as_ref(),
        retry_backend.is_some(),
        alternate_failure,
    );
    let metrics = &ctx.runtime.shared_state.shared_services().metrics;
    let retrying = match decision {
        RetryPolicyDecision::Retry { reason } => {
            metrics
                .policy_observations()
                .inc_retry_attempt(RetryAttemptTelemetryReason::from(reason));
            ctx.retry_count = ctx.retry_count.saturating_add(1);
            ctx.retry_backend = retry_backend;
            ctx.retry_transport_identity = retry_transport_identity;
            error.set_retry(true);
            true
        }
        RetryPolicyDecision::DoNotRetry { denial } => {
            if let Some(denial) = denial {
                metrics.policy_observations().inc_retry_denied(denial);
            }
            error.set_retry(false);
            false
        }
    };
    if retrying {
        ctx.terminal_classification = None;
    } else {
        ctx.terminal_classification = Some(PingoraTerminalClassification::Error(proxy_error));
    }
    error
}

fn record_pingora_backend_failure(ctx: &mut PingoraRequestContext, error: &ProxyError) {
    let Some(selected) = ctx.selected_backend.as_ref() else {
        return;
    };
    if selected.passive_health_recorded {
        return;
    }
    let Some(route) = ctx.route.as_ref() else {
        return;
    };
    let Some(classified) = classify_upstream_proxy_error(error) else {
        return;
    };
    let upstream_name = Arc::clone(&route.upstream_name);
    let backend_id = selected.id;
    let backend_addr = selected.address.clone();
    let backend_index = selected.index;
    let upstream_pool = Arc::clone(&selected.pool);
    let failure_reason = classified
        .health_failure
        .map(|failure| failure.failure_reason);
    if let Some(selected) = ctx.selected_backend.as_mut() {
        selected.passive_health_recorded = true;
    }
    let shared = ctx.runtime.shared_state.shared_services();
    if let Some(failure_reason) = failure_reason {
        record_pingora_backend_failure_metrics(
            shared.metrics.as_ref(),
            upstream_name.as_ref(),
            failure_reason,
        );
    }
    let transition = observe_classified_backend_failure_and_log(ClassifiedBackendFailureInput {
        metrics_phase: "pingora_ingress",
        upstream_name: upstream_name.as_ref(),
        backend_addr: &backend_addr,
        backend_index,
        upstream_pool: Some(&upstream_pool),
        metrics: shared.metrics.as_ref(),
        classified: &classified,
    });
    publish_passive_readiness_transition(
        ctx.runtime
            .shared_state
            .generation_state()
            .pingora_load_balancing
            .as_ref(),
        backend_id,
        transition,
    );
}

fn record_pingora_backend_failure_metrics(
    metrics: &impulse_observability::Metrics,
    upstream_name: &str,
    reason: HealthFailureReason,
) {
    match reason {
        HealthFailureReason::Timeout => metrics.request_observations().inc_timeout(),
        HealthFailureReason::Transport => metrics.request_observations().inc_backend_error(),
        HealthFailureReason::HttpStatus5xx | HealthFailureReason::Tls => return,
    }
    metrics
        .request_observations()
        .inc_route_backend_error(upstream_name);
}

fn record_passive_health_failure_unless_downstream(
    error: &Error,
    backend_response_timeout_elapsed: bool,
    record: impl FnOnce(),
) {
    if (error.esource() != &ErrorSource::Downstream || backend_response_timeout_elapsed)
        && !is_local_fd_exhaustion(error)
    {
        record();
    }
}

fn record_pingora_backend_response(ctx: &mut PingoraRequestContext, status: http::StatusCode) {
    let Some(selected) = ctx.selected_backend.as_ref() else {
        return;
    };
    if selected.passive_health_recorded {
        return;
    }
    let backend_id = selected.id;
    let backend_addr = selected.address.clone();
    let backend_index = selected.index;
    let upstream_pool = Arc::clone(&selected.pool);
    if let Some(selected) = ctx.selected_backend.as_mut() {
        selected.passive_health_recorded = true;
    }
    if status.is_server_error() {
        ctx.runtime
            .shared_state
            .shared_services()
            .metrics
            .policy_observations()
            .inc_health_failure(HealthFailureReason::HttpStatus5xx);
    }
    let transition = observe_backend_response_status_and_log(BackendHealthObservationInput {
        backend_addr: &backend_addr,
        backend_index,
        upstream_pool: Some(&upstream_pool),
        status,
    });
    publish_passive_readiness_transition(
        ctx.runtime
            .shared_state
            .generation_state()
            .pingora_load_balancing
            .as_ref(),
        backend_id,
        transition,
    );
}

fn pingora_response_constraints(preserve_upgrade: bool) -> ResponseProtocolConstraints {
    ResponseProtocolConstraints {
        protocol: ResponseNormalizationProtocol::Http1,
        preserve_upgrade,
    }
}

fn pending_header_mutation(mutation: &PluginHeaderMutation) -> PendingHeaderMutation {
    match mutation.value() {
        Some(value) => PendingHeaderMutation::Upsert {
            name: mutation.name().as_str().as_bytes().to_vec(),
            value: value.as_bytes().to_vec(),
        },
        None => PendingHeaderMutation::Remove {
            name: mutation.name().as_str().as_bytes().to_vec(),
        },
    }
}

async fn write_plugin_rejection_response(
    session: &mut Session,
    rejection: &PluginRejection,
) -> Result<()> {
    let headers = rejection
        .headers()
        .iter()
        .filter_map(|header| {
            header
                .value()
                .to_str()
                .ok()
                .map(|value| (header.name().as_str().to_string(), value.to_string()))
        })
        .collect::<Vec<_>>();
    write_downstream_response(
        session,
        rejection.status(),
        &headers,
        rejection.body(),
        None,
    )
    .await
}

#[cfg(test)]
mod tests;
