use std::{convert::Infallible, sync::Arc};

use bytes::{BufMut, BytesMut};
use impulse_config::{backend_endpoint::BackendEndpoint, runtime::RuntimeBackendTlsPolicy};
use impulse_contracts::AlternateBackendFailureReason;
#[cfg(feature = "response-cache")]
use impulse_contracts::{IngressProtocol, PluginRequestView};
use impulse_errors::{RetryPolicyDecision, is_idempotent_method};
use impulse_lb::{BackendSelectionInput, pingora_backend::GenerationSelector};
#[cfg(feature = "response-cache")]
use impulse_observability::ResponseCacheOutcome;
use impulse_observability::RetryDecisionReason;
#[cfg(feature = "response-cache")]
use impulse_plugins::ResponseCacheKeyParts;
use impulse_transport::{
    UpstreamTransportPool,
    http3::{
        UpstreamBodyFrame, UpstreamBodyWake, UpstreamExchangeRequest, UpstreamExchangeResponse,
        UpstreamRequestHead,
    },
};
use pingora_cache::{HitStatus, HttpCache, NoCacheReason, lock::LockWaitOutcome};

use super::{selection::ForwardingSelectionService, *};
#[cfg(feature = "response-cache")]
use crate::edge_core::response_processing::{CacheLookupProcessingInput, process_cache_lookup};
use crate::{
    edge_core::retry::RetryCoordinator,
    runtime::connection::{request::PendingForward, response::ForwardingPolicyTelemetry},
};

pub(in crate::quic_listener) type UpstreamRequest = Request<BoxBody<Bytes, Infallible>>;

#[derive(Clone, Debug)]
enum ResolvedAlternateBackend {
    Selected {
        id: impulse_contracts::BackendId,
        address: Arc<str>,
        transport_identity: Arc<BackendEndpoint>,
        admission_state: Arc<impulse_lb::pingora_backend::BackendSelectionState>,
    },
    Unavailable {
        reason: AlternateBackendFailureReason,
    },
}

impl ResolvedAlternateBackend {
    fn is_available(&self) -> bool {
        matches!(self, Self::Selected { .. })
    }

    fn failure_reason(&self) -> Option<AlternateBackendFailureReason> {
        match self {
            Self::Selected { .. } => None,
            Self::Unavailable { reason } => Some(*reason),
        }
    }
}

struct AlternateBodylessCandidate {
    backend_id: impulse_contracts::BackendId,
    backend: Arc<str>,
    request: UpstreamRequest,
    admission_state: Arc<impulse_lb::pingora_backend::BackendSelectionState>,
}

struct WebsocketTunnelForwardInput {
    backend_id: impulse_contracts::BackendId,
    backend: Arc<str>,
    endpoint: Arc<BackendEndpoint>,
    pending_forward: Arc<PendingForward>,
    body_rx: mpsc::Receiver<Bytes>,
}

#[cfg(feature = "response-cache")]
enum H3CacheLookup {
    Hit(ForwardSuccess),
    Miss(H3CacheMiss),
    Bypass,
}

#[cfg(feature = "response-cache")]
struct H3CacheLookupInput<'a> {
    cache_store: &'static crate::runtime::cache::BoundedPingoraMemoryCache,
    metrics: &'a Metrics,
    pending_forward: &'a PendingForward,
    has_body: bool,
    tunnel_mode: TunnelMode,
    shard_wake_signal: Option<impulse_http3_ingress::ShardWakeSignal>,
}

struct H3CacheMiss {
    cache: Option<HttpCache>,
}

impl H3CacheMiss {
    fn into_cache(mut self) -> Option<HttpCache> {
        self.cache.take()
    }
}

impl Drop for H3CacheMiss {
    fn drop(&mut self) {
        if let Some(mut cache) = self.cache.take() {
            cache.disable(NoCacheReason::UpstreamError);
        }
    }
}

struct RetryExecutionCtx<'a> {
    request_id: u64,
    route_id: impulse_contracts::RouteId,
    route_name: &'a str,
    policy: RetryCoordinator,
    policy_telemetry: &'a mut ForwardingPolicyTelemetry,
    retry_budget: &'a crate::resilience::retry_budget::RetryBudget,
    alternate_backend: Option<&'a ResolvedAlternateBackend>,
    pending_forward: &'a PendingForward,
    circuit_breakers: &'a crate::resilience::circuit_breaker::CircuitBreakers,
    transport_pool: &'a UpstreamTransportPool,
    body_wake: Option<UpstreamBodyWake>,
}

fn alternate_backend_policy_state(
    alternate_backend: Option<&ResolvedAlternateBackend>,
) -> (bool, Option<AlternateBackendFailureReason>) {
    (
        alternate_backend.is_some_and(ResolvedAlternateBackend::is_available),
        alternate_backend.and_then(ResolvedAlternateBackend::failure_reason),
    )
}

impl Http3Service {
    #[cfg(feature = "response-cache")]
    async fn lookup_h3_response_cache(input: H3CacheLookupInput<'_>) -> H3CacheLookup {
        let H3CacheLookupInput {
            cache_store,
            metrics,
            pending_forward,
            has_body,
            tunnel_mode,
            shard_wake_signal,
        } = input;
        let bypass = || {
            metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::Bypass);
            H3CacheLookup::Bypass
        };
        let Some(compiled_cache) = pending_forward.plugin_plan.response_cache() else {
            return bypass();
        };
        let mut headers = http::HeaderMap::new();
        for header in pending_forward.original_request_headers() {
            if let (Ok(name), Ok(value)) = (
                http::header::HeaderName::from_bytes(header.name()),
                http::HeaderValue::from_bytes(header.value()),
            ) {
                headers.append(name, value);
            }
        }
        let (is_upgrade, is_tunnel) = impulse_http3_ingress::tunnel_cache_flags(tunnel_mode);
        let request_header = |name: &str| pending_forward.policy_header(name);
        let Ok(representation) = process_cache_lookup(CacheLookupProcessingInput {
            metrics,
            plugin_plan: &pending_forward.plugin_plan,
            plugin_request: PluginRequestView {
                request_id: pending_forward.request_id,
                generation: pending_forward.plugin_plan.generation(),
                worker_slot: 0,
                runtime_route_id: pending_forward.route_id,
                route_id: Some(pending_forward.upstream_name.as_ref()),
                upstream_name: pending_forward.upstream_name.as_ref(),
                method: pending_forward.method.as_ref(),
                path: pending_forward.path.as_ref(),
                authority: pending_forward.authority.as_deref(),
                peer_address: pending_forward.client_addr,
                headers: Some(&request_header),
                has_body,
                body_replayable: !has_body,
                ingress_protocol: IngressProtocol::Http3,
            },
            headers: &headers,
            is_upgrade,
            is_tunnel,
        }) else {
            return bypass();
        };
        let Some(authority) = pending_forward.authority.as_deref() else {
            return bypass();
        };
        let accept_encoding = match headers
            .get_all(http::header::ACCEPT_ENCODING)
            .iter()
            .map(|value| value.to_str())
            .collect::<std::result::Result<Vec<_>, _>>()
        {
            Ok(values) => values.join(","),
            Err(_) => return bypass(),
        };
        let Some(key) = compiled_cache
            .key(ResponseCacheKeyParts {
                scheme: "https",
                authority,
                path_and_query: pending_forward.path.as_ref(),
                representation,
                accept_encoding: (!accept_encoding.is_empty()).then_some(accept_encoding.as_str()),
            })
            .map(|primary| pingora_cache::key::CacheKey::new(primary, ""))
        else {
            return bypass();
        };

        let mut cache = HttpCache::new();
        cache_store.enable(&mut cache, compiled_cache.max_object_bytes());
        cache.set_cache_key(key);
        for _ in 0..2 {
            match cache.cache_lookup().await {
                Ok(Some((meta, handler))) if meta.is_fresh(std::time::SystemTime::now()) => {
                    let response = meta.response_header_copy();
                    cache.cache_found(meta, handler, HitStatus::Fresh);
                    let (frames, body) = mpsc::channel(RESPONSE_CHUNK_CHANNEL_CAPACITY);
                    let body_pump = async move {
                        loop {
                            match cache.hit_handler().read_body().await {
                                Ok(Some(data)) => {
                                    if frames
                                        .send(Ok(UpstreamBodyFrame::Data(data)))
                                        .await
                                        .is_err()
                                    {
                                        return;
                                    }
                                    if let Some(shard_wake_signal) = &shard_wake_signal {
                                        shard_wake_signal.wake();
                                    }
                                }
                                Ok(None) => {
                                    let _ = cache.finish_hit_handler().await;
                                    if let Some(shard_wake_signal) = &shard_wake_signal {
                                        shard_wake_signal.wake();
                                    }
                                    return;
                                }
                                Err(error) => {
                                    let _ = frames
                                        .send(Err(ProxyError::Transport(format!(
                                            "response cache read failed: {error}"
                                        ))))
                                        .await;
                                    if let Some(shard_wake_signal) = &shard_wake_signal {
                                        shard_wake_signal.wake();
                                    }
                                    return;
                                }
                            }
                        }
                    };
                    if !spawn_async_task(body_pump, "h3-cache-hit") {
                        return bypass();
                    }
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Hit);
                    return H3CacheLookup::Hit(ForwardSuccess::Response {
                        status: response.status,
                        headers: response.headers.clone(),
                        body,
                        cache_miss: None,
                        cache_hit: true,
                    });
                }
                Ok(Some((meta, handler))) => {
                    metrics
                        .ingress_observations()
                        .record_response_cache_outcome(ResponseCacheOutcome::Expiry);
                    cache.cache_found(meta, handler, HitStatus::Expired);
                }
                Ok(None) => {}
                Err(_) => return bypass(),
            }
            if cache.is_cache_locked() {
                let outcome = cache.cache_lock_wait().await;
                metrics
                    .ingress_observations()
                    .record_response_cache_outcome(ResponseCacheOutcome::LockWait);
                match outcome {
                    LockWaitOutcome::Done
                    | LockWaitOutcome::TransientError
                    | LockWaitOutcome::Dangling
                    | LockWaitOutcome::AgeTimeout => continue,
                    LockWaitOutcome::WaitTimeout
                    | LockWaitOutcome::GiveUp
                    | LockWaitOutcome::Abandoned { .. } => return bypass(),
                }
            }
            cache.cache_miss();
            metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::Miss);
            return H3CacheLookup::Miss(H3CacheMiss { cache: Some(cache) });
        }
        bypass()
    }

    async fn send_upstream_request(
        backend_id: impulse_contracts::BackendId,
        backend: &str,
        request: UpstreamRequest,
        circuit_breakers: &crate::resilience::circuit_breaker::CircuitBreakers,
        transport_pool: &UpstreamTransportPool,
        body_wake: Option<UpstreamBodyWake>,
    ) -> Result<UpstreamExchangeResponse, ProxyError> {
        let breaker_permit = ForwardingSelectionService::allow_backend_request(
            circuit_breakers,
            backend_id,
            backend,
        )?;

        let request = match Self::into_upstream_exchange_request(request) {
            Ok(request) => request,
            Err(error) => {
                // Request construction failed before the backend exchange began.
                drop(breaker_permit);
                return Err(error);
            }
        };
        let send_result = transport_pool
            .execute_http3_exchange(backend, request, body_wake)
            .await;
        record_upstream_exchange_result(breaker_permit, &send_result);
        send_result
    }

    pub(in crate::quic_listener) fn into_upstream_exchange_request(
        request: UpstreamRequest,
    ) -> Result<UpstreamExchangeRequest, ProxyError> {
        let (parts, mut body) = request.into_parts();
        let (frames, frame_rx) = mpsc::channel(REQUEST_CHUNK_CHANNEL_CAPACITY);
        let body_pump = async move {
            while let Some(frame) = body.frame().await {
                let frame = match frame {
                    Ok(frame) => match frame.into_data() {
                        Ok(data) => UpstreamBodyFrame::Data(data),
                        Err(frame) => {
                            let Ok(headers) = frame.into_trailers() else {
                                continue;
                            };
                            UpstreamBodyFrame::Trailers(headers)
                        }
                    },
                    Err(never) => match never {},
                };
                if frames.send(Ok(frame)).await.is_err() {
                    return;
                }
            }
        };
        if !spawn_async_task(body_pump, "upstream-exchange-request-body") {
            return Err(ProxyError::RequestTransport(
                RequestFailure::RuntimeUnavailable,
            ));
        }
        Ok(UpstreamExchangeRequest {
            head: UpstreamRequestHead {
                method: parts.method,
                uri: parts.uri,
                version: parts.version,
                headers: parts.headers,
            },
            body: frame_rx,
        })
    }

    async fn forward_http1_websocket_tunnel(
        input: WebsocketTunnelForwardInput,
        circuit_breakers: &crate::resilience::circuit_breaker::CircuitBreakers,
        transport_pool: &UpstreamTransportPool,
        shard_wake_signal: Option<impulse_http3_ingress::ShardWakeSignal>,
        body_wake: Option<UpstreamBodyWake>,
    ) -> ForwardResult {
        let WebsocketTunnelForwardInput {
            backend_id,
            backend,
            endpoint,
            pending_forward,
            mut body_rx,
        } = input;
        let request = pending_forward.build_http1_websocket_tunnel_request(&endpoint)?;
        let response = Self::send_upstream_request(
            backend_id,
            backend.as_ref(),
            request,
            circuit_breakers,
            transport_pool,
            body_wake,
        )
        .await?;

        let upstream_status = response.head.status;
        if upstream_status != StatusCode::SWITCHING_PROTOCOLS {
            return Ok(ForwardSuccess::Response {
                status: response.head.status,
                headers: response.head.headers,
                body: response.body,
                cache_miss: None,
                cache_hit: false,
            });
        }

        let headers = response.head.headers;
        let upgrade = response.upgrade.ok_or(ProxyError::RequestProtocol(
            RequestFailure::MissingUpgradeTunnel,
        ))?;
        let tunnel = upgrade.tunnel.await.map_err(|_| {
            ProxyError::RequestTransport(RequestFailure::UpstreamTunnelTaskStopped)
        })??;
        let (mode, io) = tunnel.into_parts();
        if mode != TunnelMode::Websocket {
            return Err(ProxyError::RequestProtocol(
                RequestFailure::UnexpectedTunnelMode,
            ));
        }
        let (chunk_tx, chunk_rx) = mpsc::channel(RESPONSE_CHUNK_CHANNEL_CAPACITY);
        let fut = async move {
            let (mut reader, mut writer) = tokio::io::split(io);
            let write_fut = async {
                while let Some(chunk) = body_rx.recv().await {
                    writer.write_all(&chunk).await?;
                }
                writer.shutdown().await
            };
            let read_fut = async {
                // Read straight into `BytesMut` and split the filled part off as
                // `Bytes`: ownership moves to the response channel with no copy
                // through an intermediate stack buffer.
                let mut buf = BytesMut::with_capacity(RESPONSE_CHUNK_BYTES_LIMIT);
                loop {
                    buf.reserve(RESPONSE_CHUNK_BYTES_LIMIT);
                    match reader
                        .read_buf(&mut (&mut buf).limit(RESPONSE_CHUNK_BYTES_LIMIT))
                        .await
                    {
                        Ok(0) => return Ok::<(), std::io::Error>(()),
                        Ok(_) => {
                            if !super::response::send_response_chunk(
                                &chunk_tx,
                                shard_wake_signal.as_ref(),
                                ResponseChunk::Data(buf.split().freeze()),
                            )
                            .await
                            {
                                return Ok(());
                            }
                        }
                        Err(err) => return Err(err),
                    }
                }
            };
            match tokio::try_join!(write_fut, read_fut) {
                Ok(((), ())) => {
                    let _ = super::response::send_response_chunk(
                        &chunk_tx,
                        shard_wake_signal.as_ref(),
                        ResponseChunk::End,
                    )
                    .await;
                }
                Err(err) => {
                    let detail = err.to_string();
                    let _ = super::response::send_response_chunk(
                        &chunk_tx,
                        shard_wake_signal.as_ref(),
                        ResponseChunk::Error(ProxyError::Transport(detail)),
                    )
                    .await;
                }
            }
        };
        let _ = spawn_async_task(fut, "ws-h1-tunnel");

        Ok(ForwardSuccess::Tunnel {
            status: impulse_http3_ingress::downstream_tunnel_status(mode, upstream_status),
            headers,
            response_chunk_rx: chunk_rx,
        })
    }

    fn resolve_alternate_backend(
        selector: &GenerationSelector<RuntimeBackendTlsPolicy>,
        backend_transport_identities: &[Arc<BackendEndpoint>],
        input: BackendSelectionInput<'_>,
        metrics: &Metrics,
    ) -> ResolvedAlternateBackend {
        match ForwardingSelectionService::select_backend_excluding(
            selector,
            backend_transport_identities,
            input,
            metrics,
        ) {
            Ok(Some(BackendCandidate {
                id,
                address,
                transport_identity,
                admission_state,
                ..
            })) => ResolvedAlternateBackend::Selected {
                id,
                address,
                transport_identity,
                admission_state,
            },
            Ok(None) => {
                let reason = if selector.has_available_backend() {
                    AlternateBackendFailureReason::OnlyExcludedBackendsHealthy
                } else {
                    AlternateBackendFailureReason::NoHealthyBackends
                };
                ResolvedAlternateBackend::Unavailable { reason }
            }
            Err(_) => ResolvedAlternateBackend::Unavailable {
                reason: AlternateBackendFailureReason::PoolUnavailable,
            },
        }
    }

    fn build_alternate_bodyless_candidate(
        alternate_backend: Option<&ResolvedAlternateBackend>,
        pending_forward: &PendingForward,
    ) -> Option<AlternateBodylessCandidate> {
        match alternate_backend? {
            ResolvedAlternateBackend::Selected {
                id,
                address,
                transport_identity,
                admission_state,
            } => {
                let request = pending_forward
                    .build_bodyless_request(transport_identity)
                    .ok()?;
                Some(AlternateBodylessCandidate {
                    backend_id: *id,
                    backend: address.clone(),
                    request,
                    admission_state: Arc::clone(admission_state),
                })
            }
            ResolvedAlternateBackend::Unavailable { .. } => None,
        }
    }

    async fn retry_primary_error(
        primary_err: ProxyError,
        retry_ctx: RetryExecutionCtx<'_>,
    ) -> Result<UpstreamExchangeResponse, ProxyError> {
        let RetryExecutionCtx {
            request_id,
            route_id,
            route_name,
            policy,
            policy_telemetry,
            retry_budget,
            alternate_backend,
            pending_forward,
            circuit_breakers,
            transport_pool,
            body_wake,
        } = retry_ctx;
        let (alternate_backend_available, alternate_backend_failure) =
            alternate_backend_policy_state(alternate_backend);
        let retry_decision = policy.retry_after_error(
            &primary_err,
            policy_telemetry.retry.count,
            route_id,
            retry_budget,
            alternate_backend_available,
            alternate_backend_failure,
        );
        let (retry_reason, canonical_retry_reason) = match retry_decision {
            RetryPolicyDecision::Retry { reason } => {
                (reason.into(), RetryDecisionReason::from(reason))
            }
            RetryPolicyDecision::DoNotRetry { denial } => {
                policy_telemetry.retry.record_denial(denial);
                // Phase 6: canonical operational reason (upstream=, decision=retry)
                // with the raw denial kept as debug-only detail.
                let reason = denial
                    .map(RetryDecisionReason::from)
                    .unwrap_or(RetryDecisionReason::RetryPolicyDisabled);
                debug!(
                    "retry decision: request_id={} upstream={} decision=denied reason={} detail={:?}",
                    request_id,
                    route_name,
                    reason.slug(),
                    denial
                );
                return Err(primary_err);
            }
        };

        let Some(AlternateBodylessCandidate {
            backend_id: retry_backend_id,
            backend: retry_backend,
            request: retry_request,
            admission_state,
        }) = Self::build_alternate_bodyless_candidate(alternate_backend, pending_forward)
        else {
            return Err(primary_err);
        };
        if !admission_state.try_admit_request() {
            return Err(primary_err);
        }

        policy_telemetry.retry.record_attempt(retry_reason);
        info!(
            "retry decision: request_id={} upstream={} decision=retry reason={} backend={}",
            request_id,
            route_name,
            canonical_retry_reason.slug(),
            retry_backend
        );
        Self::send_upstream_request(
            retry_backend_id,
            retry_backend.as_ref(),
            retry_request,
            circuit_breakers,
            transport_pool,
            body_wake,
        )
        .await
    }

    pub(super) fn spawn_upstream_forward_task(
        req: &RequestEnvelope,
        pending_forward: Arc<PendingForward>,
        backend_endpoint: Arc<BackendEndpoint>,
        request: Option<UpstreamRequest>,
        websocket_tunnel_body_rx: Option<mpsc::Receiver<Bytes>>,
        exec_ctx: &ForwardingExecutionCtx<'_>,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) -> Result<oneshot::Receiver<UpstreamResult>, ProxyError> {
        let resilience = req
            .pinned_generation
            .as_ref()
            .map(|generation| generation.state().resilience.as_ref())
            .unwrap_or(shared_ctx.resilience);
        let circuit_breakers = Arc::clone(&resilience.circuit_breakers);
        let retry_budget = Arc::clone(&resilience.retry_budget);
        let (backend_endpoints, alternate_selector, alternate_generation) = req
            .pinned_generation
            .as_ref()
            .and_then(|generation| {
                let state = generation.state();
                let route = state.route_runtime(pending_forward.upstream_id)?;
                Some((
                    Arc::clone(&state.backend_endpoints_by_id),
                    Some(Arc::clone(&route.selector)),
                    generation.generation(),
                ))
            })
            .unwrap_or_else(|| {
                (
                    Arc::clone(&exec_ctx.backend_endpoints),
                    shared_ctx
                        .pingora_load_balancing
                        .selector_by_id(pending_forward.upstream_id)
                        .cloned(),
                    shared_ctx.generation,
                )
            });
        let transport_pool = Arc::clone(&exec_ctx.upstream_transport_pool);
        let alternate_pool_available = req.upstream_pool.is_some();
        let alternate_metrics = Arc::clone(&shared_ctx.metrics);
        let alternate_worker_slot = shared_ctx.worker_slot;
        #[cfg(feature = "response-cache")]
        let response_cache_store = exec_ctx.response_cache;
        let trace_span_for_upstream = req.trace_span().cloned();
        let (result_tx, result_rx) = oneshot::channel::<UpstreamResult>();
        let shard_wake_signal = shared_ctx.shard_wake_signal.clone();
        let body_wake = shard_wake_signal
            .clone()
            .map(|signal| Arc::new(move || signal.wake()) as UpstreamBodyWake);
        let tunnel_mode = req.tunnel_mode();
        let bodyless_mode = req.bodyless_mode;
        let request_id = req.request_id;
        let method_idempotent = is_idempotent_method(&req.method);
        let policy = RetryCoordinator::new(method_idempotent, bodyless_mode);
        let fut = async move {
            let resolve_alternate = || {
                if !alternate_pool_available {
                    return None;
                }
                let Some(selector) = alternate_selector.as_ref() else {
                    alternate_metrics
                        .runtime_observations()
                        .inc_pingora_lb_selector_failure();
                    return Some(ResolvedAlternateBackend::Unavailable {
                        reason: AlternateBackendFailureReason::PoolUnavailable,
                    });
                };
                let excluded = [pending_forward.backend_id];
                Some(Self::resolve_alternate_backend(
                    selector,
                    backend_endpoints.as_ref(),
                    BackendSelectionInput::new(
                        alternate_generation,
                        pending_forward.lb_key.as_ref(),
                        &excluded,
                        false,
                    )
                    .with_worker_slot(alternate_worker_slot),
                    alternate_metrics.as_ref(),
                ))
            };
            let mut alternate_backend = None;
            let route_name = pending_forward.upstream_name.as_ref();
            let route_id = pending_forward.route_id;
            let primary_backend_id = pending_forward.backend_id;
            let primary_backend = pending_forward.backend_addr.as_ref();
            let circuit_breakers = circuit_breakers.as_ref();
            let retry_budget = retry_budget.as_ref();
            let transport_pool = transport_pool.as_ref();
            let mut policy_telemetry = ForwardingPolicyTelemetry::default();
            let result: ForwardResult = async {
                #[cfg(feature = "response-cache")]
                let cache_miss = if let Some(cache_store) = response_cache_store
                    .filter(|_| pending_forward.plugin_plan.response_cache().is_some())
                {
                    match Self::lookup_h3_response_cache(H3CacheLookupInput {
                        cache_store,
                        metrics: alternate_metrics.as_ref(),
                        pending_forward: pending_forward.as_ref(),
                        has_body: !bodyless_mode,
                        tunnel_mode,
                        shard_wake_signal: shard_wake_signal.clone(),
                    })
                    .await
                    {
                        H3CacheLookup::Hit(response) => return Ok(response),
                        H3CacheLookup::Miss(cache) => Some(cache),
                        H3CacheLookup::Bypass => None,
                    }
                } else {
                    None
                };
                #[cfg(not(feature = "response-cache"))]
                let cache_miss = None;
                retry_budget.mark_primary(route_id);

                let h1_websocket = impulse_http3_ingress::requires_h1_websocket_adaptation(
                    tunnel_mode,
                    backend_endpoint.scheme() == BackendScheme::Http,
                );
                let forward_success: ForwardSuccess = if h1_websocket {
                    let Some(body_rx) = websocket_tunnel_body_rx else {
                        return Err(ProxyError::Transport(
                            "websocket H1 tunnels require a downstream body channel".into(),
                        ));
                    };
                    Self::forward_http1_websocket_tunnel(
                        WebsocketTunnelForwardInput {
                            backend_id: primary_backend_id,
                            backend: Arc::clone(&pending_forward.backend_addr),
                            endpoint: backend_endpoint.clone(),
                            pending_forward: Arc::clone(&pending_forward),
                            body_rx,
                        },
                        circuit_breakers,
                        transport_pool,
                        shard_wake_signal.clone(),
                        body_wake.clone(),
                    )
                    .await?
                } else {
                    let request = request.ok_or_else(|| {
                        ProxyError::Transport(
                            "missing upstream request for non-websocket forward".into(),
                        )
                    })?;
                    let response: UpstreamExchangeResponse = match Self::send_upstream_request(
                        primary_backend_id,
                        primary_backend,
                        request,
                        circuit_breakers,
                        transport_pool,
                        body_wake.clone(),
                    )
                    .await
                    {
                        Ok(response) => response,
                        Err(primary_err) => {
                            alternate_backend = alternate_backend.or_else(resolve_alternate);
                            Self::retry_primary_error(
                                primary_err,
                                RetryExecutionCtx {
                                    request_id,
                                    route_id,
                                    route_name,
                                    policy,
                                    policy_telemetry: &mut policy_telemetry,
                                    retry_budget,
                                    alternate_backend: alternate_backend.as_ref(),
                                    pending_forward: pending_forward.as_ref(),
                                    circuit_breakers,
                                    transport_pool,
                                    body_wake: body_wake.clone(),
                                },
                            )
                            .await?
                        }
                    };

                    ForwardSuccess::Response {
                        status: response.head.status,
                        headers: response.head.headers,
                        body: response.body,
                        cache_miss: cache_miss.and_then(H3CacheMiss::into_cache),
                        cache_hit: false,
                    }
                };
                Ok(forward_success)
            }
            .await;
            if result_tx
                .send(UpstreamResult {
                    forward: result,
                    policy: policy_telemetry,
                })
                .is_ok()
                && let Some(shard_wake_signal) = shard_wake_signal
            {
                shard_wake_signal.wake();
            }
        };
        let spawned = match trace_span_for_upstream {
            Some(span) => spawn_async_task(fut.instrument(span), "upstream"),
            None => spawn_async_task(fut, "upstream"),
        };
        if !spawned {
            return Err(ProxyError::Transport(
                "dropping upstream task: no runtime available".into(),
            ));
        }
        Ok(result_rx)
    }
}

fn record_upstream_exchange_result<T>(
    breaker_permit: crate::resilience::circuit_breaker::CircuitBreakerPermit<'_>,
    result: &Result<T, ProxyError>,
) {
    match result {
        Ok(_) => breaker_permit.record_success(),
        // Only transient backend transport failures count toward the breaker.
        // Admission, request construction, and protocol errors can occur locally.
        Err(ProxyError::Transport(_) | ProxyError::Timeout) => breaker_permit.record_failure(),
        Err(_) => drop(breaker_permit),
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use impulse_contracts::BackendId;
    use impulse_errors::{BridgeError, PoolError, ProxyError, RequestFailure};

    use super::record_upstream_exchange_result;
    use crate::resilience::circuit_breaker::CircuitBreakers;

    #[test]
    fn local_pool_rejections_do_not_open_backend_circuit_breaker() {
        let breakers = CircuitBreakers::new(true, 3, Duration::from_secs(30), 1, 1);
        let backend = BackendId::new(0);

        let local_pool_errors = [
            PoolError::BackendOverloaded("api".to_string()),
            PoolError::UnknownBackend("missing".to_string()),
            PoolError::CircuitOpen("api".to_string()),
            PoolError::InflightLimiterClosed,
        ];
        for error in local_pool_errors {
            let permit = breakers.allow_request(backend).expect("breaker is closed");
            record_upstream_exchange_result::<()>(permit, &Err(ProxyError::Pool(error)));
        }

        assert!(breakers.allow_request(backend).is_some());
    }

    #[test]
    fn local_pool_rejection_releases_half_open_probe() {
        let breakers = CircuitBreakers::new(true, 1, Duration::ZERO, 1, 1);
        let backend = BackendId::new(0);
        breakers
            .allow_request(backend)
            .expect("initial request")
            .record_failure();

        let permit = breakers.allow_request(backend).expect("half-open probe");
        record_upstream_exchange_result::<()>(
            permit,
            &Err(ProxyError::Pool(PoolError::BackendOverloaded(
                "api".to_string(),
            ))),
        );

        assert!(breakers.allow_request(backend).is_some());
    }

    #[test]
    fn backend_exchange_failures_still_open_backend_circuit_breaker() {
        let breakers = CircuitBreakers::new(true, 3, Duration::from_secs(30), 1, 1);
        let backend = BackendId::new(0);

        let backend_errors = [
            ProxyError::Transport("connection failed".to_string()),
            ProxyError::Timeout,
            ProxyError::Transport("connection reset".to_string()),
        ];
        for error in backend_errors {
            let permit = breakers.allow_request(backend).expect("breaker is closed");
            record_upstream_exchange_result::<()>(permit, &Err(error));
        }

        assert!(breakers.allow_request(backend).is_none());
    }

    #[test]
    fn local_request_and_protocol_errors_do_not_open_backend_circuit_breaker() {
        let breakers = CircuitBreakers::new(true, 3, Duration::from_secs(30), 1, 1);
        let backend = BackendId::new(0);
        let local_errors = [
            ProxyError::RequestProtocol(RequestFailure::RequestTrailersRequireHttp2),
            ProxyError::Protocol("invalid local request framing".to_string()),
            ProxyError::RequestTransport(RequestFailure::RuntimeUnavailable),
            ProxyError::Bridge(BridgeError::InvalidHeader),
            ProxyError::Tls("invalid local TLS setup".to_string()),
        ];

        for error in local_errors {
            let permit = breakers.allow_request(backend).expect("breaker is closed");
            record_upstream_exchange_result::<()>(permit, &Err(error));
        }

        assert!(breakers.allow_request(backend).is_some());
    }
}
