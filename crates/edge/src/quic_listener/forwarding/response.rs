use std::sync::Arc;

use bytes::{Bytes, BytesMut};
use impulse_contracts::HealthFailureReason;
#[cfg(any(feature = "response-cache", feature = "response-compression"))]
use impulse_contracts::{IngressProtocol, PluginRequestView};
use impulse_errors::{UpstreamProxyErrorKind, classify_upstream_proxy_error};
#[cfg(feature = "response-cache")]
use impulse_observability::ResponseCacheOutcome;
#[cfg(feature = "response-compression")]
use impulse_observability::ResponseCompressionAction;
#[cfg(feature = "response-cache")]
use impulse_plugins::CachePluginFillDecision;
use impulse_transport::http3::{UpstreamBody, UpstreamBodyFrame};
#[cfg(feature = "response-cache")]
use pingora_cache::CacheMeta;
use pingora_cache::{HttpCache, NoCacheReason};
use pingora_core::protocols::http::compression::Algorithm;
#[cfg(feature = "response-cache")]
use pingora_http::ResponseHeader;
use tokio::task::AbortHandle;

use super::*;
use crate::{
    edge_core::{
        body_guardrails::{
            BodyLimitKind, ProgressiveEmissionPolicy, RESPONSE_BODY_TOO_LARGE_BODY,
            ResponseBodyGuardrailConfig, ResponseBodyGuardrailDecision, ResponseBodyGuardrailInput,
            checked_response_body_guardrails, is_unknown_length_response_prebuffer_reason,
            response_chunk_ranges,
        },
        response_processing::{
            ResponseProcessingInput, ResponseProcessingResult, RouteDecisionHeader,
            apply_route_decision_header, process_response,
        },
    },
    runtime::connection::{
        direct_response::{
            ChunkPoll, DirectResponseBody, ResponseSource, response_body_guardrail_chunk,
        },
        response::{
            ImmediateResponseStart, ResponseBodyPumpPlan, ResponseChunk, ResponseStartDecision,
            ResponseStartMetadata, ResponseStartObservation, response_headers_for_h3,
        },
        stream::{
            BackendFailureReason, CompletionReason, ResponseEmissionState, TerminalReason,
            TimeoutReason,
        },
    },
};

const RESPONSE_GZIP_LEVEL: u32 = 6;
pub(in crate::quic_listener) const RESPONSE_WRITE_COALESCE_BYTES: usize = 16 * 1024;

pub(super) async fn send_response_chunk(
    sender: &mpsc::Sender<ResponseChunk>,
    shard_wake_signal: Option<&impulse_http3_ingress::ShardWakeSignal>,
    chunk: ResponseChunk,
) -> bool {
    if sender.send(chunk).await.is_err() {
        return false;
    }
    if let Some(shard_wake_signal) = shard_wake_signal {
        shard_wake_signal.wake();
    }
    true
}

struct ResponseCompressionByteMetrics {
    metrics: Arc<Metrics>,
    input: usize,
    output: usize,
}

impl Drop for ResponseCompressionByteMetrics {
    fn drop(&mut self) {
        self.metrics
            .ingress_observations()
            .add_response_compression_bytes(self.input, self.output);
    }
}

#[cfg(feature = "response-cache")]
fn prepare_response_cache(
    cache_miss: Option<HttpCache>,
    status: http::StatusCode,
    headers: &http::HeaderMap,
    decision: CachePluginFillDecision,
    metrics: &Metrics,
) -> Option<HttpCache> {
    let mut cache = cache_miss?;
    let CachePluginFillDecision::Store {
        stored_at,
        fresh_until,
    } = decision
    else {
        metrics
            .ingress_observations()
            .record_response_cache_outcome(ResponseCacheOutcome::Rejection);
        cache.disable(NoCacheReason::OriginNotCache);
        return None;
    };
    let Ok(mut response) = ResponseHeader::build(status, Some(headers.len())) else {
        metrics
            .ingress_observations()
            .record_response_cache_outcome(ResponseCacheOutcome::Rejection);
        cache.disable(NoCacheReason::StorageError);
        return None;
    };
    for (name, value) in headers {
        if response.append_header(name.clone(), value.clone()).is_err() {
            metrics
                .ingress_observations()
                .record_response_cache_outcome(ResponseCacheOutcome::Rejection);
            cache.disable(NoCacheReason::StorageError);
            return None;
        }
    }
    cache.set_cache_meta(CacheMeta::new(fresh_until, stored_at, 0, 0, response));
    Some(cache)
}

struct ResponseCacheFill {
    cache: Option<HttpCache>,
}

impl ResponseCacheFill {
    fn new(cache: Option<HttpCache>) -> Self {
        Self { cache }
    }

    fn disable(&mut self, reason: NoCacheReason) {
        if let Some(mut cache) = self.cache.take() {
            cache.disable(reason);
        }
    }
}

impl Drop for ResponseCacheFill {
    fn drop(&mut self) {
        self.disable(NoCacheReason::UpstreamError);
    }
}

async fn write_response_cache_chunk(cache_fill: &mut ResponseCacheFill, chunk: &Bytes) {
    let failure = if let Some(cache) = cache_fill.cache.as_mut() {
        if !cache.track_body_bytes_for_max_file_size(chunk.len()) {
            Some(NoCacheReason::ResponseTooLarge)
        } else if let Some(writer) = cache.miss_handler() {
            writer
                .write_body(chunk.clone(), false)
                .await
                .err()
                .map(|_| NoCacheReason::StorageError)
        } else {
            Some(NoCacheReason::StorageError)
        }
    } else {
        None
    };
    if let Some(reason) = failure {
        cache_fill.disable(reason);
    }
}

async fn finish_response_cache(cache_fill: &mut ResponseCacheFill) {
    let Some(mut cache) = cache_fill.cache.take() else {
        return;
    };
    let Some(writer) = cache.miss_handler() else {
        cache.disable(NoCacheReason::StorageError);
        return;
    };
    if writer.write_body(Bytes::new(), true).await.is_ok() {
        let _ = cache.finish_miss_handler().await;
    } else {
        cache.disable(NoCacheReason::StorageError);
    }
}

fn response_body_wait_timeout_reason(
    guardrails: ResponseBodyGuardrailConfig,
    body_started_at: tokio::time::Instant,
    _last_body_progress_at: tokio::time::Instant,
) -> TimeoutReason {
    if body_started_at.elapsed() >= guardrails.total_timeout {
        TimeoutReason::ResponseBodyTotal
    } else {
        TimeoutReason::ResponseBodyIdle
    }
}

#[cfg(test)]
fn simple_response_headers(status: http::StatusCode, body: &[u8]) -> Vec<quiche::h3::Header> {
    impulse_http3_ingress::response_headers_with_defaults(
        status,
        body,
        std::iter::empty::<(&[u8], &[u8])>(),
        None,
    )
}

#[cfg(test)]
fn overload_response_headers(body: &[u8], retry_after_seconds: u32) -> Vec<quiche::h3::Header> {
    let retry_after = retry_after_seconds.max(1).to_string();
    impulse_http3_ingress::response_headers_with_defaults(
        http::StatusCode::SERVICE_UNAVAILABLE,
        body,
        std::iter::empty::<(&[u8], &[u8])>(),
        Some((b"retry-after", retry_after.as_bytes())),
    )
}

#[cfg(test)]
fn admission_rejection_headers(
    response: &impulse_contracts::BoundedRejectionResponse,
) -> Vec<quiche::h3::Header> {
    let retry_after = response
        .retry_after_seconds
        .map(|seconds| seconds.max(1).to_string());
    let mut headers = Vec::with_capacity(2);
    if let Some(challenge) = response.www_authenticate {
        headers.push((b"www-authenticate".as_slice(), challenge.as_bytes()));
    }
    if let Some(retry_after) = retry_after.as_deref() {
        headers.push((b"retry-after".as_slice(), retry_after.as_bytes()));
    }
    impulse_http3_ingress::response_headers_with_defaults(
        response.status,
        response.body,
        headers,
        None,
    )
}

#[cfg(test)]
fn response_headers_with_defaults(
    status: http::StatusCode,
    body: &[u8],
    headers: &[(String, String)],
) -> Vec<quiche::h3::Header> {
    response_headers_with_defaults_and_extra(status, body, headers, None)
}

#[cfg(test)]
fn response_headers_with_defaults_and_extra(
    status: http::StatusCode,
    body: &[u8],
    headers: &[(String, String)],
    extra_header: Option<(&str, &str)>,
) -> Vec<quiche::h3::Header> {
    impulse_http3_ingress::response_headers_with_defaults(
        status,
        body,
        headers
            .iter()
            .map(|(name, value)| (name.as_bytes(), value.as_bytes())),
        extra_header.map(|(name, value)| (name.as_bytes(), value.as_bytes())),
    )
}

impl Http3Service {
    #[allow(clippy::too_many_arguments)]
    fn fail_response_start_state_transition(
        stream_id: u64,
        req: &mut RequestEnvelope,
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        shared_ctx: &ForwardingSharedCtx<'_>,
        status: http::StatusCode,
        headers_sent: bool,
        attempted: &'static str,
    ) -> Result<bool, ProxyError> {
        let metrics = shared_ctx.metrics.as_ref();
        let proxy_err = ProxyError::Transport(format!(
            "invalid request execution transition: {} from {:?}",
            attempted,
            req.phase(),
        ));
        let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
            metrics,
            Self::request_outcome_route_target(req),
            Self::request_outcome_backend_target(req),
            req.start.elapsed(),
            Some(http::StatusCode::INTERNAL_SERVER_ERROR),
            &proxy_err,
            None,
        );
        error!(
            "response start state transition failed on stream {}: {} from {:?}",
            stream_id,
            attempted,
            req.phase(),
        );
        if !headers_sent {
            Self::send_simple_response(
                h3,
                quic,
                stream_id,
                http::StatusCode::INTERNAL_SERVER_ERROR,
                b"internal server error\n",
            )
            .map_err(|err| {
                ProxyError::Protocol(format!(
                    "failed to send internal error response after state transition failure: {:?}",
                    err
                ))
            })?;
            req.response_status = Some(http::StatusCode::INTERNAL_SERVER_ERROR.as_u16());
        } else {
            req.response_status = Some(status.as_u16());
            let _ = impulse_http3_ingress::send_response_body(h3, quic, stream_id, b"", true);
        }
        req.transition_to_terminal_with_cleanup(
            TerminalReason::BackendFailed(BackendFailureReason::UpstreamProtocol),
            metrics,
        );
        Ok(true)
    }

    fn into_deferred_response_start_chunk(
        metadata: ResponseStartMetadata,
    ) -> Option<ResponseChunk> {
        metadata.headers_deferred.then_some(ResponseChunk::Start {
            status: metadata.status,
            headers: metadata.headers,
            alt_svc_value: metadata.alt_svc_value,
        })
    }

    pub(super) fn prepare_response_start_decision(
        req: &RequestEnvelope,
        success: ForwardSuccess,
        progress_config: &StreamProgressConfig,
        metrics: &Metrics,
    ) -> ResponseStartDecision {
        let (
            status,
            resp_headers,
            response_body,
            prebuilt_response_chunk_rx,
            mut cache_miss,
            cache_hit,
        ) = match success {
            ForwardSuccess::Response {
                status,
                headers,
                body,
                cache_miss,
                cache_hit,
            } => (status, headers, Some(body), None, cache_miss, cache_hit),
            ForwardSuccess::Tunnel {
                status,
                headers,
                response_chunk_rx,
            } => (status, headers, None, Some(response_chunk_rx), None, false),
        };
        let request_mode = req.request_mode();
        let tunnel_response = impulse_http3_ingress::tunnel_response_established(
            req.tunnel_mode(),
            &req.method,
            status,
        );
        let response_body_mode = if tunnel_response {
            ResponseBodyMode::TunnelSuccess
        } else if request_mode.suppresses_response_body() {
            ResponseBodyMode::HeadRequest
        } else {
            ResponseBodyMode::Normal
        };
        let upstream_content_length = resp_headers
            .get(http::header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.parse::<usize>().ok());
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let Some(pending_forward) = req.pending_forward() else {
            return ResponseStartDecision::BackendFailure(ProxyError::Transport(
                "upstream response is missing its generation-pinned request policy".into(),
            ));
        };
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let plugin_plan = req
            .processing
            .as_ref()
            .and_then(|state| state.response_plugin_plan.as_deref())
            .unwrap_or(&pending_forward.plugin_plan);
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let has_response_plugins =
            !plugin_plan.cache_policy().is_empty() || !plugin_plan.response_policy().is_empty();
        #[cfg(feature = "response-compression")]
        let request_headers = has_response_plugins.then(|| {
            let mut headers = http::HeaderMap::new();
            for header in pending_forward.original_request_headers() {
                if let (Ok(name), Ok(value)) = (
                    http::header::HeaderName::from_bytes(header.name()),
                    http::HeaderValue::from_bytes(header.value()),
                ) {
                    headers.append(name, value);
                }
            }
            headers
        });
        #[cfg(any(feature = "response-cache", feature = "response-compression"))]
        let request_header = |name: &str| pending_forward.policy_header(name);
        let processed_response = process_response(ResponseProcessingInput {
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            metrics,
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            plugin_plan,
            #[cfg(any(feature = "response-cache", feature = "response-compression"))]
            plugin_request: has_response_plugins.then(|| PluginRequestView {
                request_id: req.request_id,
                generation: plugin_plan.generation(),
                worker_slot: 0,
                runtime_route_id: pending_forward.route_id,
                route_id: req.upstream_name.as_deref(),
                upstream_name: pending_forward.upstream_name.as_ref(),
                method: &req.method,
                path: &req.path,
                authority: req.authority.as_deref(),
                peer_address: pending_forward.client_addr,
                headers: Some(&request_header),
                has_body: !req.bodyless_mode,
                body_replayable: req.bodyless_mode,
                ingress_protocol: IngressProtocol::Http3,
            }),
            status,
            upstream_headers: &resp_headers,
            body_mode: response_body_mode,
            constraints: ResponseProtocolConstraints {
                protocol: ResponseNormalizationProtocol::Http3,
                preserve_upgrade: false,
            },
            #[cfg(feature = "response-compression")]
            request_method: &req.method,
            #[cfg(feature = "response-compression")]
            request_headers: request_headers.as_ref(),
            #[cfg(feature = "response-cache")]
            cache_fill_enabled: cache_miss.is_some(),
            #[cfg(feature = "response-cache")]
            cache_representation: None,
            #[cfg(feature = "response-cache")]
            now: std::time::SystemTime::now(),
        });
        let ResponseProcessingResult {
            headers: mut response_headers,
            body_forwarding_enabled,
            emit_end_stream_on_headers,
            #[cfg(feature = "response-compression")]
            compression,
            #[cfg(feature = "response-cache")]
            cache,
        } = processed_response;
        #[cfg(feature = "response-compression")]
        if matches!(compression.action, ResponseCompressionAction::Gzip)
            && let Some(policy) = plugin_plan.response_compression()
        {
            policy.apply_selected_representation_headers(&mut response_headers, compression);
        }
        let progressive_body_emission_allowed = !emit_end_stream_on_headers;
        let response_guardrails = ResponseBodyGuardrailConfig {
            idle_timeout: progress_config.backend_body_idle_timeout,
            total_timeout: progress_config.backend_body_total_timeout,
            max_body_bytes: progress_config.max_response_body_bytes,
            unknown_length_prebuffer_bytes: progress_config.unknown_length_response_prebuffer_bytes,
            chunk_bytes: RESPONSE_CHUNK_BYTES_LIMIT,
        };
        let preflight_guardrail = checked_response_body_guardrails(
            response_guardrails,
            ResponseBodyGuardrailInput {
                elapsed: Duration::ZERO,
                idle_for: Duration::ZERO,
                bytes_received: 0,
                prebuffered_bytes: 0,
                next_chunk_bytes: 0,
                declared_content_length: upstream_content_length,
                headers_emitted: false,
                progressive_emission_allowed: progressive_body_emission_allowed,
                body_forwarding_enabled,
                exempt_from_body_size_cap: tunnel_response,
            },
        );
        if matches!(
            preflight_guardrail,
            Err(ResponseBodyGuardrailDecision::Reject {
                kind: BodyLimitKind::BodySize,
            })
        ) {
            if let Some(mut cache) = cache_miss.take() {
                cache.disable(NoCacheReason::ResponseTooLarge);
            }
            return ResponseStartDecision::ImmediateTerminal {
                metadata: ResponseStartMetadata {
                    status: http::StatusCode::SERVICE_UNAVAILABLE,
                    headers: Vec::new(),
                    alt_svc_value: None,
                    headers_deferred: false,
                },
                terminal: ImmediateResponseStart::SyntheticBody(RESPONSE_BODY_TOO_LARGE_BODY),
                observation: ResponseStartObservation::ProxyError {
                    status: http::StatusCode::SERVICE_UNAVAILABLE,
                    error: ProxyError::Pool(PoolError::BackendOverloaded(
                        "response prebuffer cap".into(),
                    )),
                    overload_reason: Some(OverloadShedReason::ResponsePrebufferCap),
                },
            };
        }

        #[cfg(feature = "response-compression")]
        if req.pending_forward().is_some_and(|pending_forward| {
            !pending_forward.plugin_plan.response_policy().is_empty()
        }) {
            metrics
                .ingress_observations()
                .record_response_compression_outcome(compression.action);
        }
        #[cfg(feature = "response-compression")]
        let compress_response = matches!(compression.action, ResponseCompressionAction::Gzip);
        #[cfg(not(feature = "response-compression"))]
        let compress_response = false;
        #[cfg(feature = "response-cache")]
        let mut response_cache =
            prepare_response_cache(cache_miss, status, &response_headers, cache, metrics);
        #[cfg(not(feature = "response-cache"))]
        let mut response_cache = None;
        apply_route_decision_header(
            &mut response_headers,
            RouteDecisionHeader {
                enabled: req.routing_transparency_enabled,
                expose_header: req.routing_transparency_expose_header,
                header_name: &req.routing_transparency_header_name,
                include_reason: req.routing_transparency_include_reason,
                upstream_name: req.upstream_name.as_deref(),
                route_path_len: req.route_path_len,
                route_host_specific: req.route_host_specific,
                route_reason: req.route_reason.as_ref(),
                backend_lb: req.backend_lb,
            },
        );
        let headers: Vec<(Vec<u8>, Vec<u8>)> = response_headers
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect();

        let defer_headers_until_body_validated = matches!(
            preflight_guardrail,
            Ok(crate::edge_core::body_guardrails::EvaluatedResponseBodyGuardrail {
                streaming,
                ..
            }) if matches!(
                streaming.emission,
                ProgressiveEmissionPolicy::PrebufferUntilValidated
            )
        );
        let observation = ResponseStartObservation::Status {
            status,
            backend_used: !cache_hit,
        };

        if emit_end_stream_on_headers {
            if let Some(cache) = response_cache.take() {
                let mut cache_fill = ResponseCacheFill::new(Some(cache));
                let _ = spawn_async_task(
                    async move {
                        let started = match cache_fill.cache.as_mut() {
                            Some(cache) => cache.set_miss_handler().await.is_ok(),
                            None => false,
                        };
                        if started {
                            finish_response_cache(&mut cache_fill).await;
                        } else {
                            cache_fill.disable(NoCacheReason::StorageError);
                        }
                    },
                    "h3-cache-empty-fill",
                );
            }
            return ResponseStartDecision::ImmediateTerminal {
                metadata: ResponseStartMetadata {
                    status,
                    headers,
                    alt_svc_value: Some(progress_config.alt_svc_value.clone()),
                    headers_deferred: false,
                },
                terminal: ImmediateResponseStart::NormalizedHeadersOnly,
                observation,
            };
        }

        if let Some(response_chunk_rx) = prebuilt_response_chunk_rx {
            if let Some(mut cache) = response_cache.take() {
                cache.disable(NoCacheReason::OriginNotCache);
            }
            return ResponseStartDecision::StreamingPrebuilt {
                metadata: ResponseStartMetadata {
                    status,
                    headers,
                    alt_svc_value: Some(progress_config.alt_svc_value.clone()),
                    headers_deferred: false,
                },
                response_chunk_rx,
                observation,
            };
        }

        let Some(response_body) = response_body else {
            if let Some(mut cache) = response_cache.take() {
                cache.disable(NoCacheReason::UpstreamError);
            }
            return ResponseStartDecision::BackendFailure(ProxyError::Transport(
                "non-tunnel responses must carry an HTTP body stream".into(),
            ));
        };

        ResponseStartDecision::StreamingBodyPump {
            metadata: ResponseStartMetadata {
                status,
                headers,
                alt_svc_value: Some(progress_config.alt_svc_value.clone()),
                headers_deferred: defer_headers_until_body_validated,
            },
            response_body,
            pump: ResponseBodyPumpPlan {
                guardrails: response_guardrails,
                upstream_content_length,
                body_forwarding_enabled,
                progressive_emission_allowed: progressive_body_emission_allowed,
                defer_headers_until_body_validated,
                tunnel_response,
                compress_response,
                response_cache,
            },
            observation,
        }
    }

    /// Handle an already-resolved `ForwardResult`, applying health transitions
    /// and sending the H3 response.
    pub(super) fn handle_forward_result(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        req: &RequestEnvelope,
        result: ForwardResult,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) -> Result<(), quiche::h3::Error> {
        let metrics = shared_ctx.metrics.as_ref();
        let overload_retry_after_seconds = shared_ctx.resilience.shed_retry_after_seconds;
        let route_target = Self::request_outcome_route_target(req);
        let backend_target = Self::request_outcome_backend_target(req);

        let (backend_id, backend_addr, backend_index) =
            match (req.backend_id, &req.backend_addr, req.backend_index) {
                (Some(id), Some(address), Some(index)) => (id, address.as_ref(), index),
                _ => {
                    let status = if req.method.is_empty() || req.path.is_empty() {
                        http::StatusCode::BAD_REQUEST
                    } else {
                        http::StatusCode::SERVICE_UNAVAILABLE
                    };
                    let _ = crate::runtime::connection::outcome::observe_status_outcome(
                        metrics,
                        route_target,
                        backend_target,
                        req.start.elapsed(),
                        status,
                    );
                    return Self::send_simple_response(
                        h3,
                        quic,
                        stream_id,
                        status,
                        b"no upstream available\n",
                    );
                }
            };

        let upstream_pool = req.upstream_pool.clone();

        match result {
            Ok(_) => {
                error!("Unexpected successful forward result in error handler path");
                metrics.request_observations().inc_backend_error();
                let _ = crate::runtime::connection::outcome::observe_status_outcome(
                    metrics,
                    route_target,
                    backend_target,
                    req.start.elapsed(),
                    http::StatusCode::BAD_GATEWAY,
                );
                Self::send_simple_response(
                    h3,
                    quic,
                    stream_id,
                    http::StatusCode::BAD_GATEWAY,
                    b"unexpected upstream state\n",
                )
            }
            Err(ProxyError::Bridge(err)) => {
                error!("Bridge error: {:?}", err);
                let _ = crate::runtime::connection::outcome::observe_status_outcome(
                    metrics,
                    route_target,
                    backend_target,
                    req.start.elapsed(),
                    http::StatusCode::BAD_REQUEST,
                );
                Self::log_access(req, 400);
                Self::send_simple_response(
                    h3,
                    quic,
                    stream_id,
                    http::StatusCode::BAD_REQUEST,
                    b"invalid request\n",
                )
            }
            Err(ProxyError::Pool(PoolError::BackendOverloaded(reason))) => {
                let overload_reason = if is_unknown_length_response_prebuffer_reason(&reason) {
                    metrics
                        .request_observations()
                        .inc_response_prebuffer_limit_reject();
                    OverloadShedReason::ResponsePrebufferCap
                } else {
                    OverloadShedReason::BackendInflight
                };
                let overload_error = ProxyError::Pool(PoolError::BackendOverloaded(reason));
                let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
                    metrics,
                    route_target,
                    backend_target,
                    req.start.elapsed(),
                    Some(http::StatusCode::SERVICE_UNAVAILABLE),
                    &overload_error,
                    Some(overload_reason),
                );
                Self::log_access(req, 503);
                Self::send_overload_response(
                    h3,
                    quic,
                    stream_id,
                    b"backend overloaded, retry later\n",
                    overload_retry_after_seconds,
                )
            }
            Err(ProxyError::Pool(PoolError::CircuitOpen(reason))) => {
                metrics.policy_observations().inc_circuit_breaker_rejected();
                let circuit_open = ProxyError::Pool(PoolError::CircuitOpen(reason));
                let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
                    metrics,
                    route_target,
                    backend_target,
                    req.start.elapsed(),
                    Some(http::StatusCode::SERVICE_UNAVAILABLE),
                    &circuit_open,
                    Some(OverloadShedReason::CircuitOpen),
                );
                Self::log_access(req, 503);
                Self::send_overload_response(
                    h3,
                    quic,
                    stream_id,
                    b"backend circuit open, retry later\n",
                    overload_retry_after_seconds,
                )
            }
            Err(ProxyError::Pool(pool_err @ PoolError::InflightLimiterClosed))
            | Err(ProxyError::Pool(pool_err @ PoolError::UnknownBackend(_))) => {
                debug_assert!(Self::is_internal_pool_control_error(&pool_err));
                match &pool_err {
                    PoolError::InflightLimiterClosed => {
                        error!("Upstream pool inflight limiter closed");
                    }
                    PoolError::UnknownBackend(_) => {
                        error!("Upstream pool unknown backend");
                    }
                    _ => {}
                }
                metrics.request_observations().inc_backend_error();
                let _ = crate::runtime::connection::outcome::observe_status_outcome(
                    metrics,
                    route_target,
                    backend_target,
                    req.start.elapsed(),
                    http::StatusCode::BAD_GATEWAY,
                );
                Self::log_access(req, 502);
                Self::send_simple_response(
                    h3,
                    quic,
                    stream_id,
                    http::StatusCode::BAD_GATEWAY,
                    b"upstream error\n",
                )
            }
            Err(err) => {
                let Some(classified) = classify_upstream_proxy_error(&err) else {
                    error!(
                        "request_id={} upstream={} backend={} unclassified forward error: {:?}",
                        req.request_id,
                        req.upstream_name.as_deref().unwrap_or("-"),
                        backend_addr,
                        err
                    );
                    metrics.request_observations().inc_backend_error();
                    let _ = crate::runtime::connection::outcome::observe_status_outcome(
                        metrics,
                        route_target,
                        backend_target,
                        req.start.elapsed(),
                        http::StatusCode::BAD_GATEWAY,
                    );
                    Self::log_access(req, 502);
                    return Self::send_simple_response(
                        h3,
                        quic,
                        stream_id,
                        http::StatusCode::BAD_GATEWAY,
                        b"upstream error\n",
                    );
                };
                Self::log_classified_upstream_failure(
                    "data_plane",
                    Some(req.request_id),
                    req.upstream_name.as_deref(),
                    backend_addr,
                    &classified,
                );
                let transition =
                    crate::runtime::connection::outcome::observe_classified_backend_failure_and_log(
                        crate::runtime::connection::outcome::ClassifiedBackendFailureInput {
                            metrics_phase: "data_plane",
                            upstream_name: req.upstream_name.as_deref().unwrap_or("unknown"),
                            backend_addr,
                            backend_index,
                            upstream_pool: upstream_pool.as_ref(),
                            metrics,
                            classified: &classified,
                        },
                    );
                crate::runtime::connection::outcome::publish_passive_readiness_transition(
                    shared_ctx.pingora_load_balancing,
                    backend_id,
                    transition,
                );
                match classified.kind {
                    UpstreamProxyErrorKind::Timeout => {
                        metrics.request_observations().inc_timeout();
                        let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
                            metrics,
                            route_target,
                            backend_target,
                            req.start.elapsed(),
                            Some(http::StatusCode::SERVICE_UNAVAILABLE),
                            &err,
                            None,
                        );
                        Self::log_access(req, 503);
                        Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::SERVICE_UNAVAILABLE,
                            b"upstream timeout\n",
                        )
                    }
                    UpstreamProxyErrorKind::Tls => {
                        let _ = crate::runtime::connection::outcome::observe_status_outcome(
                            metrics,
                            route_target,
                            backend_target,
                            req.start.elapsed(),
                            http::StatusCode::INTERNAL_SERVER_ERROR,
                        );
                        Self::log_access(req, 500);
                        Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::INTERNAL_SERVER_ERROR,
                            b"internal server error\n",
                        )
                    }
                    UpstreamProxyErrorKind::Protocol => {
                        metrics.request_observations().inc_backend_error();
                        let _ = crate::runtime::connection::outcome::observe_status_outcome(
                            metrics,
                            route_target,
                            backend_target,
                            req.start.elapsed(),
                            http::StatusCode::BAD_GATEWAY,
                        );
                        Self::log_access(req, 502);
                        Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::BAD_GATEWAY,
                            b"upstream protocol error\n",
                        )
                    }
                    UpstreamProxyErrorKind::Transport => {
                        metrics.request_observations().inc_backend_error();
                        let _ = crate::runtime::connection::outcome::observe_status_outcome(
                            metrics,
                            route_target,
                            backend_target,
                            req.start.elapsed(),
                            http::StatusCode::BAD_GATEWAY,
                        );
                        Self::log_access(req, 502);
                        Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::BAD_GATEWAY,
                            b"upstream error\n",
                        )
                    }
                }
            }
        }
    }

    pub(super) fn send_simple_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        status: http::StatusCode,
        body: &[u8],
    ) -> Result<(), quiche::h3::Error> {
        impulse_http3_ingress::write_simple_response(h3, quic, stream_id, status, body)
    }

    pub(super) fn send_overload_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        body: &[u8],
        retry_after_seconds: u32,
    ) -> Result<(), quiche::h3::Error> {
        impulse_http3_ingress::write_overload_response(
            h3,
            quic,
            stream_id,
            body,
            retry_after_seconds,
        )
    }

    pub(super) fn send_admission_rejection_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        response: &impulse_contracts::BoundedRejectionResponse,
    ) -> Result<(), quiche::h3::Error> {
        let retry_after = response
            .retry_after_seconds
            .map(|seconds| seconds.max(1).to_string());
        let mut headers = Vec::with_capacity(2);
        if let Some(challenge) = response.www_authenticate {
            headers.push((b"www-authenticate".as_slice(), challenge.as_bytes()));
        }
        if let Some(retry_after) = retry_after.as_deref() {
            headers.push((b"retry-after".as_slice(), retry_after.as_bytes()));
        }
        impulse_http3_ingress::write_complete_response(
            h3,
            quic,
            stream_id,
            response.status,
            response.body,
            headers,
            None,
        )
    }

    pub(super) fn send_plugin_rejection_response(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        response: &impulse_contracts::PluginRejection,
    ) -> Result<(), quiche::h3::Error> {
        let headers = response
            .headers()
            .iter()
            .map(|header| (header.name().as_str().as_bytes(), header.value().as_bytes()));
        impulse_http3_ingress::write_complete_response(
            h3,
            quic,
            stream_id,
            response.status(),
            response.body(),
            headers,
            None,
        )
    }

    fn send_response_start_headers(
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        stream_id: u64,
        metadata: &ResponseStartMetadata,
        end_stream: bool,
    ) -> Result<(), ProxyError> {
        impulse_http3_ingress::send_response_head(
            h3,
            quic,
            stream_id,
            metadata.status,
            response_headers_for_h3(&metadata.headers, metadata.alt_svc_value.as_ref()),
            end_stream,
        )
        .map_err(|err| {
            ProxyError::Protocol(format!("failed to send HTTP/3 response headers: {:?}", err))
        })
        .map(|_| ())
    }

    fn spawn_response_body_pump(
        req: &RequestEnvelope,
        response_body: UpstreamBody,
        deferred_start: Option<ResponseChunk>,
        pump: ResponseBodyPumpPlan,
        metrics: Arc<Metrics>,
        shard_wake_signal: Option<impulse_http3_ingress::ShardWakeSignal>,
    ) -> (mpsc::Receiver<ResponseChunk>, Option<AbortHandle>) {
        let (chunk_tx, chunk_rx) = mpsc::channel::<ResponseChunk>(RESPONSE_CHUNK_CHANNEL_CAPACITY);
        let fail_tx = chunk_tx.clone();
        let fail_wake_signal = shard_wake_signal.clone();
        let fut = async move {
            let mut body = response_body;
            let mut response_cache = ResponseCacheFill::new(pump.response_cache);
            if let Some(cache) = response_cache.cache.as_mut()
                && cache.set_miss_handler().await.is_err()
            {
                response_cache.disable(NoCacheReason::StorageError);
            }
            let mut deferred_start = deferred_start;
            let body_started_at = tokio::time::Instant::now();
            let mut last_body_progress_at = body_started_at;
            let mut response_bytes_received: usize = 0;
            let mut prebuffered_bytes: usize = 0;
            let mut buffered_chunks: Vec<Bytes> = Vec::new();
            let mut buffered_trailers: Option<Vec<(Vec<u8>, Vec<u8>)>> = None;
            let mut compressor = pump
                .compress_response
                .then(|| Algorithm::Gzip.compressor(RESPONSE_GZIP_LEVEL))
                .flatten();
            let mut compression_metrics =
                compressor.as_ref().map(|_| ResponseCompressionByteMetrics {
                    metrics,
                    input: 0,
                    output: 0,
                });
            loop {
                let wait_decision = checked_response_body_guardrails(
                    pump.guardrails,
                    ResponseBodyGuardrailInput {
                        elapsed: body_started_at.elapsed(),
                        idle_for: last_body_progress_at.elapsed(),
                        bytes_received: response_bytes_received,
                        prebuffered_bytes,
                        next_chunk_bytes: 0,
                        declared_content_length: pump.upstream_content_length,
                        headers_emitted: !pump.defer_headers_until_body_validated,
                        progressive_emission_allowed: pump.progressive_emission_allowed,
                        body_forwarding_enabled: pump.body_forwarding_enabled,
                        exempt_from_body_size_cap: pump.tunnel_response,
                    },
                );
                let streaming = match wait_decision {
                    Ok(evaluated) => evaluated.streaming,
                    other => {
                        if let Err(other) = other
                            && let Some(chunk) = response_body_guardrail_chunk(other)
                        {
                            let _ =
                                send_response_chunk(&chunk_tx, shard_wake_signal.as_ref(), chunk)
                                    .await;
                        }
                        return;
                    }
                };
                let frame_fut = body.recv();
                let result = tokio::time::timeout(streaming.wait_timeout, frame_fut).await;
                match result {
                    Err(_elapsed) => {
                        let _ = send_response_chunk(
                            &chunk_tx,
                            shard_wake_signal.as_ref(),
                            ResponseChunk::Timeout(response_body_wait_timeout_reason(
                                pump.guardrails,
                                body_started_at,
                                last_body_progress_at,
                            )),
                        )
                        .await;
                        return;
                    }
                    Ok(Some(Ok(frame))) => match frame {
                        UpstreamBodyFrame::Data(data) => {
                            if !data.is_empty() {
                                last_body_progress_at = tokio::time::Instant::now();
                            }
                            let data_decision = checked_response_body_guardrails(
                                pump.guardrails,
                                ResponseBodyGuardrailInput {
                                    elapsed: body_started_at.elapsed(),
                                    idle_for: last_body_progress_at.elapsed(),
                                    bytes_received: response_bytes_received,
                                    prebuffered_bytes,
                                    next_chunk_bytes: data.len(),
                                    declared_content_length: pump.upstream_content_length,
                                    headers_emitted: !pump.defer_headers_until_body_validated,
                                    progressive_emission_allowed: pump.progressive_emission_allowed,
                                    body_forwarding_enabled: pump.body_forwarding_enabled,
                                    exempt_from_body_size_cap: pump.tunnel_response,
                                },
                            );
                            let evaluated = match data_decision {
                                Ok(evaluated) => evaluated,
                                other => {
                                    if let Err(other) = other
                                        && let Some(chunk) = response_body_guardrail_chunk(other)
                                    {
                                        let _ = send_response_chunk(
                                            &chunk_tx,
                                            shard_wake_signal.as_ref(),
                                            chunk,
                                        )
                                        .await;
                                    }
                                    return;
                                }
                            };
                            let streaming = evaluated.streaming;
                            response_bytes_received = evaluated.next_state.bytes_received;
                            prebuffered_bytes = evaluated.next_state.prebuffered_bytes;
                            for (start, end) in
                                response_chunk_ranges(data.len(), streaming.chunk_emission)
                            {
                                let mut chunk = data.slice(start..end);
                                if let Some(compressor) = compressor.as_mut() {
                                    if let Some(metrics) = compression_metrics.as_mut() {
                                        metrics.input = metrics.input.saturating_add(chunk.len());
                                    }
                                    chunk = match compressor.encode(&chunk, false) {
                                        Ok(chunk) => chunk,
                                        Err(error) => {
                                            let _ = send_response_chunk(
                                                &chunk_tx,
                                                shard_wake_signal.as_ref(),
                                                ResponseChunk::Error(ProxyError::Transport(
                                                    format!("response compression failed: {error}"),
                                                )),
                                            )
                                            .await;
                                            return;
                                        }
                                    };
                                    if let Some(metrics) = compression_metrics.as_mut() {
                                        metrics.output = metrics.output.saturating_add(chunk.len());
                                    }
                                }
                                if chunk.is_empty() {
                                    continue;
                                }
                                if !matches!(
                                    streaming.emission,
                                    ProgressiveEmissionPolicy::SuppressBody
                                ) {
                                    write_response_cache_chunk(&mut response_cache, &chunk).await;
                                }
                                for (start, end) in
                                    response_chunk_ranges(chunk.len(), streaming.chunk_emission)
                                {
                                    let chunk = chunk.slice(start..end);
                                    match streaming.emission {
                                        ProgressiveEmissionPolicy::PrebufferUntilValidated => {
                                            buffered_chunks.push(chunk);
                                        }
                                        ProgressiveEmissionPolicy::StreamProgressively => {
                                            if !send_response_chunk(
                                                &chunk_tx,
                                                shard_wake_signal.as_ref(),
                                                ResponseChunk::Data(chunk),
                                            )
                                            .await
                                            {
                                                return;
                                            }
                                        }
                                        ProgressiveEmissionPolicy::SuppressBody => {}
                                    }
                                }
                            }
                        }
                        UpstreamBodyFrame::Trailers(trailers) => {
                            let trailer_headers = collect_h3_trailers(&trailers);
                            if !trailer_headers.is_empty() {
                                if pump.defer_headers_until_body_validated || pump.compress_response
                                {
                                    buffered_trailers = Some(trailer_headers);
                                } else if !send_response_chunk(
                                    &chunk_tx,
                                    shard_wake_signal.as_ref(),
                                    ResponseChunk::Trailers {
                                        headers: trailer_headers,
                                    },
                                )
                                .await
                                {
                                    return;
                                }
                            }
                        }
                    },
                    Ok(Some(Err(error))) => {
                        let _ = send_response_chunk(
                            &chunk_tx,
                            shard_wake_signal.as_ref(),
                            ResponseChunk::Error(error),
                        )
                        .await;
                        return;
                    }
                    Ok(None) => {
                        let final_chunk = if let Some(compressor) = compressor.as_mut() {
                            match compressor.encode(&[], true) {
                                Ok(chunk) => Some(chunk),
                                Err(error) => {
                                    let _ = send_response_chunk(
                                        &chunk_tx,
                                        shard_wake_signal.as_ref(),
                                        ResponseChunk::Error(ProxyError::Transport(format!(
                                            "response compression failed: {error}"
                                        ))),
                                    )
                                    .await;
                                    return;
                                }
                            }
                        } else {
                            None
                        };
                        if let (Some(metrics), Some(chunk)) =
                            (compression_metrics.as_mut(), final_chunk.as_ref())
                        {
                            metrics.output = metrics.output.saturating_add(chunk.len());
                        }
                        if let Some(chunk) = final_chunk.as_ref()
                            && !chunk.is_empty()
                            && pump.body_forwarding_enabled
                        {
                            write_response_cache_chunk(&mut response_cache, chunk).await;
                        }
                        if pump.defer_headers_until_body_validated
                            && let Some(chunk) = final_chunk.as_ref()
                            && !chunk.is_empty()
                        {
                            buffered_chunks.push(chunk.clone());
                        }
                        if let Some(start) = deferred_start.take()
                            && !send_response_chunk(&chunk_tx, shard_wake_signal.as_ref(), start)
                                .await
                        {
                            return;
                        }
                        if pump.defer_headers_until_body_validated {
                            for chunk in buffered_chunks {
                                if !send_response_chunk(
                                    &chunk_tx,
                                    shard_wake_signal.as_ref(),
                                    ResponseChunk::Data(chunk),
                                )
                                .await
                                {
                                    return;
                                }
                            }
                        } else if let Some(chunk) = final_chunk
                            && !chunk.is_empty()
                            && !send_response_chunk(
                                &chunk_tx,
                                shard_wake_signal.as_ref(),
                                ResponseChunk::Data(chunk),
                            )
                            .await
                        {
                            return;
                        }
                        if let Some(headers) = buffered_trailers
                            && !send_response_chunk(
                                &chunk_tx,
                                shard_wake_signal.as_ref(),
                                ResponseChunk::Trailers { headers },
                            )
                            .await
                        {
                            return;
                        }
                        finish_response_cache(&mut response_cache).await;
                        let _ = send_response_chunk(
                            &chunk_tx,
                            shard_wake_signal.as_ref(),
                            ResponseChunk::End,
                        )
                        .await;
                        return;
                    }
                }
            }
        };
        let abort = match (runtime_handle(), req.trace_span().cloned()) {
            (Some(handle), Some(span)) => Some(handle.spawn(fut.instrument(span)).abort_handle()),
            (Some(handle), None) => Some(handle.spawn(fut).abort_handle()),
            (None, _) => {
                if fail_tx
                    .try_send(ResponseChunk::Error(ProxyError::RequestTransport(
                        RequestFailure::RuntimeUnavailable,
                    )))
                    .is_ok()
                    && let Some(shard_wake_signal) = fail_wake_signal.as_ref()
                {
                    shard_wake_signal.wake();
                }
                None
            }
        };
        (chunk_rx, abort)
    }

    fn observe_response_start_transition(
        req: &RequestEnvelope,
        observation: &ResponseStartObservation,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) {
        let metrics = shared_ctx.metrics.as_ref();
        let resilience = shared_ctx.resilience;
        match observation {
            ResponseStartObservation::Status {
                status,
                backend_used,
            } => {
                if *backend_used
                    && let (Some(id), Some(addr), Some(idx)) =
                        (req.backend_id, &req.backend_addr, req.backend_index)
                {
                    if status.is_server_error() {
                        metrics
                            .policy_observations()
                            .inc_health_failure(HealthFailureReason::HttpStatus5xx);
                    }
                    let transition = crate::runtime::connection::outcome::observe_backend_response_status_and_log(
                        crate::runtime::connection::outcome::BackendHealthObservationInput {
                            backend_addr: addr,
                            backend_index: idx,
                            upstream_pool: req.upstream_pool.as_ref(),
                            status: *status,
                        },
                    );
                    crate::runtime::connection::outcome::publish_passive_readiness_transition(
                        shared_ctx.pingora_load_balancing,
                        id,
                        transition,
                    );
                }
                let _ = crate::runtime::connection::outcome::observe_status_outcome(
                    metrics,
                    Self::request_outcome_route_target(req),
                    Self::request_outcome_backend_target(req),
                    req.start.elapsed(),
                    *status,
                );
                resilience
                    .adaptive_admission
                    .observe(req.start.elapsed(), false);
                Self::log_access(req, status.as_u16());
            }
            ResponseStartObservation::ProxyError {
                status,
                error,
                overload_reason,
            } => {
                let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
                    metrics,
                    Self::request_outcome_route_target(req),
                    Self::request_outcome_backend_target(req),
                    req.start.elapsed(),
                    Some(*status),
                    error,
                    *overload_reason,
                );
                resilience
                    .adaptive_admission
                    .observe(req.start.elapsed(), true);
                Self::log_access(req, status.as_u16());
            }
        }
    }

    pub(super) fn apply_response_start_decision(
        stream_id: u64,
        req: &mut RequestEnvelope,
        decision: ResponseStartDecision,
        quic: &mut quiche::Connection,
        h3: &mut quiche::h3::Connection,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) -> Result<bool, ProxyError> {
        let metrics = shared_ctx.metrics.as_ref();
        if !matches!(&decision, ResponseStartDecision::BackendFailure(_)) {
            req.transition_request_body_forward_closed(metrics);
        }
        match decision {
            ResponseStartDecision::ImmediateTerminal {
                metadata,
                terminal,
                observation,
            } => {
                if let ResponseStartObservation::ProxyError {
                    overload_reason, ..
                } = &observation
                {
                    req.set_terminal_overload_reason(*overload_reason);
                }
                match terminal {
                    ImmediateResponseStart::NormalizedHeadersOnly => {
                        Self::send_response_start_headers(h3, quic, stream_id, &metadata, true)?;
                    }
                    ImmediateResponseStart::SyntheticBody(body) => {
                        Self::send_simple_response(h3, quic, stream_id, metadata.status, body)
                            .map_err(|err| {
                                ProxyError::Protocol(format!(
                                    "failed to send terminal response: {:?}",
                                    err
                                ))
                            })?;
                    }
                }
                req.response_status = Some(metadata.status.as_u16());
                let _ = req.complete_with(|| {
                    Self::observe_response_start_transition(req, &observation, shared_ctx)
                });
                req.transition_to_terminal_with_cleanup(
                    TerminalReason::Completed(CompletionReason::ImmediateResponse),
                    metrics,
                );
                Ok(true)
            }
            ResponseStartDecision::StreamingPrebuilt {
                metadata,
                response_chunk_rx,
                observation,
            } => {
                Self::send_response_start_headers(h3, quic, stream_id, &metadata, false)?;
                req.response_status = Some(metadata.status.as_u16());
                if let Err(state_err) = req.transition_to_streaming_response(
                    response_chunk_rx,
                    ResponseEmissionState::HeadersSent,
                ) {
                    return Self::fail_response_start_state_transition(
                        stream_id,
                        req,
                        h3,
                        quic,
                        shared_ctx,
                        metadata.status,
                        true,
                        state_err.attempted(),
                    );
                }
                let _ = req.complete_with(|| {
                    Self::observe_response_start_transition(req, &observation, shared_ctx)
                });
                Ok(false)
            }
            ResponseStartDecision::StreamingBodyPump {
                metadata,
                response_body,
                pump,
                observation,
            } => {
                let response_status = metadata.status;
                let response_headers_sent = metadata.response_headers_sent();
                if !metadata.headers_deferred {
                    Self::send_response_start_headers(h3, quic, stream_id, &metadata, false)?;
                }
                let deferred_start = Self::into_deferred_response_start_chunk(metadata);
                // Plain pass-through bodies stay on the direct path. The transport wakes the
                // owning shard when it queues an upstream body frame.
                let (response_source, body_pump_abort) = if pump.streams_directly() {
                    let config = pump.direct_config();
                    (
                        ResponseSource::Direct(Box::new(DirectResponseBody::new(
                            response_body,
                            config,
                        ))),
                        None,
                    )
                } else {
                    let (chunk_rx, abort) = Self::spawn_response_body_pump(
                        req,
                        response_body,
                        deferred_start,
                        pump,
                        Arc::clone(&shared_ctx.metrics),
                        shared_ctx.shard_wake_signal.clone(),
                    );
                    (ResponseSource::Pump(chunk_rx), abort)
                };
                req.response_status = Some(response_status.as_u16());
                if let Err(state_err) = req.transition_to_streaming_response(
                    response_source,
                    if response_headers_sent {
                        ResponseEmissionState::HeadersSent
                    } else {
                        ResponseEmissionState::DeferredHeaders
                    },
                ) {
                    if let Some(abort) = body_pump_abort {
                        abort.abort();
                    }
                    return Self::fail_response_start_state_transition(
                        stream_id,
                        req,
                        h3,
                        quic,
                        shared_ctx,
                        response_status,
                        response_headers_sent,
                        state_err.attempted(),
                    );
                }
                req.set_response_body_pump_abort(body_pump_abort);
                let _ = req.complete_with(|| {
                    Self::observe_response_start_transition(req, &observation, shared_ctx)
                });
                Ok(false)
            }
            ResponseStartDecision::BackendFailure(err) => Err(err),
        }
    }

    fn next_response_data(req: &mut RequestEnvelope) -> Option<Bytes> {
        loop {
            let chunk = match req.try_next_response_chunk() {
                Some(ChunkPoll::Chunk(chunk)) => Some(chunk),
                Some(ChunkPoll::Empty | ChunkPoll::Disconnected) | None => None,
            };
            match chunk {
                Some(ResponseChunk::Data(data)) if data.is_empty() => continue,
                Some(ResponseChunk::Data(data)) => return Some(data),
                Some(chunk) => req.defer_pending_chunk(chunk),
                None => {}
            }
            return None;
        }
    }

    /// Merge `first` with the data chunks that follow it in the channel, up to
    /// `RESPONSE_WRITE_COALESCE_BYTES`, so several small chunks become one write.
    ///
    /// Chunk order is preserved. A chunk that does not fit, and any non-data chunk
    /// (trailers, end, error), is left queued for the next write. Nothing is copied
    /// unless at least two chunks are actually merged.
    pub(in crate::quic_listener) fn coalesce_response_data(
        req: &mut RequestEnvelope,
        first: Bytes,
    ) -> Bytes {
        if first.is_empty()
            || first.len() >= RESPONSE_WRITE_COALESCE_BYTES
            || req.has_pending_chunk()
        {
            return first;
        }
        let Some(mut next) = Self::next_response_data(req) else {
            return first;
        };
        if first.len() + next.len() > RESPONSE_WRITE_COALESCE_BYTES {
            // Nothing to merge with: send `first` untouched and keep `next` for the
            // following write instead of copying `first` into a fresh buffer.
            req.set_pending_chunk(Some(ResponseChunk::Data(next)));
            return first;
        }

        let mut combined = BytesMut::with_capacity(RESPONSE_WRITE_COALESCE_BYTES);
        combined.extend_from_slice(&first);
        loop {
            let available = RESPONSE_WRITE_COALESCE_BYTES - combined.len();
            if next.len() > available {
                req.set_pending_chunk(Some(ResponseChunk::Data(next)));
                break;
            }
            combined.extend_from_slice(&next);
            if combined.len() == RESPONSE_WRITE_COALESCE_BYTES {
                break;
            }
            let Some(data) = Self::next_response_data(req) else {
                break;
            };
            next = data;
        }
        combined.freeze()
    }

    pub(super) fn flush_response_chunks(
        stream_id: u64,
        req: &mut RequestEnvelope,
        quic: &mut quiche::Connection,
        h3: &mut quiche::h3::Connection,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) -> bool {
        let metrics = shared_ctx.metrics.as_ref();
        let resilience = shared_ctx.resilience;
        let mut terminal = false;
        loop {
            let chunk = match req.take_pending_chunk() {
                Some(c) => c,
                None => match req.try_next_response_chunk() {
                    None => return false,
                    Some(ChunkPoll::Chunk(chunk)) => chunk,
                    Some(ChunkPoll::Empty) => break,
                    Some(ChunkPoll::Disconnected) => {
                        req.transition_to_terminal_with_cleanup(
                            TerminalReason::BackendFailed(
                                BackendFailureReason::ResponseStreamAborted,
                            ),
                            metrics,
                        );
                        terminal = true;
                        break;
                    }
                },
            };
            match chunk {
                ResponseChunk::Start {
                    status,
                    headers,
                    alt_svc_value,
                } => {
                    match impulse_http3_ingress::send_response_head(
                        h3,
                        quic,
                        stream_id,
                        status,
                        response_headers_for_h3(&headers, alt_svc_value.as_ref()),
                        false,
                    ) {
                        Ok(_) => {
                            req.set_response_emission_state(ResponseEmissionState::HeadersSent);
                        }
                        Err(quiche::h3::Error::StreamBlocked) => {
                            req.set_pending_chunk(Some(ResponseChunk::Start {
                                status,
                                headers,
                                alt_svc_value,
                            }));
                            break;
                        }
                        Err(err) => {
                            error!(
                                "HTTP/3 send_response protocol error on stream {}: {:?}",
                                stream_id, err
                            );
                            metrics.request_observations().inc_backend_error();
                            let _ = crate::runtime::connection::outcome::observe_status_outcome(
                                metrics,
                                Self::request_outcome_route_target(req),
                                Self::request_outcome_backend_target(req),
                                req.start.elapsed(),
                                status,
                            );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            req.transition_to_terminal_with_cleanup(
                                TerminalReason::BackendFailed(
                                    BackendFailureReason::ResponseWriteFailed,
                                ),
                                metrics,
                            );
                            terminal = true;
                            break;
                        }
                    }
                }
                ResponseChunk::Data(data) => {
                    let data = Self::coalesce_response_data(req, data);
                    match impulse_http3_ingress::send_response_body(
                        h3, quic, stream_id, &data, false,
                    ) {
                        Ok(written) if written < data.len() => {
                            // Partial write: keep only the unsent tail and retry once the
                            // stream is writable again.
                            req.set_response_emission_state(ResponseEmissionState::StreamingBody);
                            req.set_pending_chunk(Some(ResponseChunk::Data(data.slice(written..))));
                            break;
                        }
                        Ok(_) => {
                            req.set_response_emission_state(ResponseEmissionState::StreamingBody);
                        }
                        // `Done` means no bytes could be written yet (flow control); it is
                        // retryable, like `StreamBlocked`.
                        Err(quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done) => {
                            req.set_pending_chunk(Some(ResponseChunk::Data(data)));
                            break;
                        }
                        Err(err) => {
                            error!(
                                "HTTP/3 send_body data protocol error on stream {}: {:?}",
                                stream_id, err
                            );
                            metrics.request_observations().inc_backend_error();
                            let _ = crate::runtime::connection::outcome::observe_status_outcome(
                                metrics,
                                Self::request_outcome_route_target(req),
                                Self::request_outcome_backend_target(req),
                                req.start.elapsed(),
                                req.response_status
                                    .and_then(|status| http::StatusCode::from_u16(status).ok())
                                    .unwrap_or(http::StatusCode::BAD_GATEWAY),
                            );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            req.transition_to_terminal_with_cleanup(
                                TerminalReason::BackendFailed(
                                    BackendFailureReason::ResponseWriteFailed,
                                ),
                                metrics,
                            );
                            terminal = true;
                            break;
                        }
                    }
                }
                ResponseChunk::Trailers { headers } => {
                    match impulse_http3_ingress::send_response_trailers(
                        h3,
                        quic,
                        stream_id,
                        headers
                            .iter()
                            .map(|(name, value)| (name.as_slice(), value.as_slice())),
                    ) {
                        Ok(_) => {
                            req.set_response_emission_state(ResponseEmissionState::TrailersPending);
                        }
                        Err(quiche::h3::Error::StreamBlocked) => {
                            req.set_pending_chunk(Some(ResponseChunk::Trailers { headers }));
                            break;
                        }
                        Err(err) => {
                            error!(
                                "HTTP/3 send_additional_headers protocol error on stream {}: {:?}",
                                stream_id, err
                            );
                            metrics.request_observations().inc_backend_error();
                            let _ = crate::runtime::connection::outcome::observe_status_outcome(
                                metrics,
                                Self::request_outcome_route_target(req),
                                Self::request_outcome_backend_target(req),
                                req.start.elapsed(),
                                req.response_status
                                    .and_then(|status| http::StatusCode::from_u16(status).ok())
                                    .unwrap_or(http::StatusCode::BAD_GATEWAY),
                            );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            req.transition_to_terminal_with_cleanup(
                                TerminalReason::BackendFailed(
                                    BackendFailureReason::ResponseWriteFailed,
                                ),
                                metrics,
                            );
                            terminal = true;
                            break;
                        }
                    }
                }
                ResponseChunk::End => {
                    match impulse_http3_ingress::send_response_body(h3, quic, stream_id, b"", true)
                    {
                        Ok(_) => {
                            req.set_response_emission_state(ResponseEmissionState::EndPending);
                            req.transition_to_terminal_with_cleanup(
                                TerminalReason::Completed(CompletionReason::ResponseStreamFinished),
                                metrics,
                            );
                            terminal = true;
                            break;
                        }
                        Err(quiche::h3::Error::StreamBlocked | quiche::h3::Error::Done) => {
                            req.set_pending_chunk(Some(ResponseChunk::End));
                            break;
                        }
                        Err(err) => {
                            error!(
                                "HTTP/3 send_body end protocol error on stream {}: {:?}",
                                stream_id, err
                            );
                            metrics.request_observations().inc_backend_error();
                            let _ = crate::runtime::connection::outcome::observe_status_outcome(
                                metrics,
                                Self::request_outcome_route_target(req),
                                Self::request_outcome_backend_target(req),
                                req.start.elapsed(),
                                req.response_status
                                    .and_then(|status| http::StatusCode::from_u16(status).ok())
                                    .unwrap_or(http::StatusCode::BAD_GATEWAY),
                            );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            req.transition_to_terminal_with_cleanup(
                                TerminalReason::BackendFailed(
                                    BackendFailureReason::ResponseWriteFailed,
                                ),
                                metrics,
                            );
                            terminal = true;
                            break;
                        }
                    }
                }
                ResponseChunk::Error(err) => {
                    let classified = classify_upstream_proxy_error(&err);
                    if !req.response_headers_sent() {
                        let (status, body): (http::StatusCode, &[u8]) =
                            match (&err, classified.as_ref()) {
                                (ProxyError::Pool(PoolError::BackendOverloaded(_)), _) => (
                                    http::StatusCode::SERVICE_UNAVAILABLE,
                                    b"upstream response body too large\n",
                                ),
                                (_, Some(classified))
                                    if classified.kind == UpstreamProxyErrorKind::Timeout =>
                                {
                                    (http::StatusCode::SERVICE_UNAVAILABLE, b"upstream timeout\n")
                                }
                                _ => (http::StatusCode::BAD_GATEWAY, b"upstream error\n"),
                            };
                        let _ = Self::send_simple_response(h3, quic, stream_id, status, body);
                    } else {
                        // The advertised response is incomplete, so a clean FIN would
                        // incorrectly present truncated bytes as a successful response.
                        let _ = impulse_http3_ingress::cancel_response_stream(
                            quic, stream_id, 0x102, // H3_INTERNAL_ERROR
                        );
                    }
                    let upstream_name = req.upstream_name.as_deref();
                    let upstream_pool = req.upstream_pool.as_ref();
                    if let (Some(id), Some(addr), Some(idx), Some(classified)) = (
                        req.backend_id,
                        req.backend_addr.as_deref(),
                        req.backend_index,
                        classified.as_ref(),
                    ) {
                        let transition = crate::runtime::connection::outcome::observe_classified_backend_failure_and_log(
                            crate::runtime::connection::outcome::ClassifiedBackendFailureInput {
                                metrics_phase: "data_plane",
                                upstream_name: upstream_name.unwrap_or("unknown"),
                                backend_addr: addr,
                                backend_index: idx,
                                upstream_pool,
                                metrics,
                                classified,
                            },
                        );
                        crate::runtime::connection::outcome::publish_passive_readiness_transition(
                            shared_ctx.pingora_load_balancing,
                            id,
                            transition,
                        );
                    } else if let (Some(id), Some(addr), Some(idx)) = (
                        req.backend_id,
                        req.backend_addr.as_deref(),
                        req.backend_index,
                    ) {
                        let transition = crate::runtime::connection::outcome::observe_backend_response_status_and_log(
                            crate::runtime::connection::outcome::BackendHealthObservationInput {
                                backend_addr: addr,
                                backend_index: idx,
                                upstream_pool,
                                status: req
                                    .response_status
                                    .and_then(|code| http::StatusCode::from_u16(code).ok())
                                    .unwrap_or(http::StatusCode::INTERNAL_SERVER_ERROR),
                            },
                        );
                        crate::runtime::connection::outcome::publish_passive_readiness_transition(
                            shared_ctx.pingora_load_balancing,
                            id,
                            transition,
                        );
                    }
                    match err {
                        ProxyError::Timeout => {
                            metrics.request_observations().inc_timeout();
                            let _ =
                                crate::runtime::connection::outcome::observe_proxy_error_outcome(
                                    metrics,
                                    Self::request_outcome_route_target(req),
                                    Self::request_outcome_backend_target(req),
                                    req.start.elapsed(),
                                    req.response_status
                                        .and_then(|status| http::StatusCode::from_u16(status).ok())
                                        .or(Some(http::StatusCode::SERVICE_UNAVAILABLE)),
                                    &err,
                                    None,
                                );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            debug!(
                                "Upstream {} body timeout latency_ms {}",
                                req.backend_addr.as_deref().unwrap_or("?"),
                                req.start.elapsed().as_millis()
                            );
                        }
                        ProxyError::Pool(PoolError::BackendOverloaded(reason)) => {
                            let overload_reason =
                                if is_unknown_length_response_prebuffer_reason(&reason) {
                                    metrics
                                        .request_observations()
                                        .inc_response_prebuffer_limit_reject();
                                    OverloadShedReason::ResponsePrebufferCap
                                } else {
                                    OverloadShedReason::BackendInflight
                                };
                            let overload_error =
                                ProxyError::Pool(PoolError::BackendOverloaded(reason.clone()));
                            let _ =
                                crate::runtime::connection::outcome::observe_proxy_error_outcome(
                                    metrics,
                                    Self::request_outcome_route_target(req),
                                    Self::request_outcome_backend_target(req),
                                    req.start.elapsed(),
                                    req.response_status
                                        .and_then(|status| http::StatusCode::from_u16(status).ok())
                                        .or(Some(http::StatusCode::SERVICE_UNAVAILABLE)),
                                    &overload_error,
                                    Some(overload_reason),
                                );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            error!(
                                "Upstream {} overload in response body path: {}",
                                req.backend_addr.as_deref().unwrap_or("?"),
                                reason
                            );
                        }
                        _ => {
                            metrics.request_observations().inc_backend_error();
                            let _ =
                                crate::runtime::connection::outcome::observe_proxy_error_outcome(
                                    metrics,
                                    Self::request_outcome_route_target(req),
                                    Self::request_outcome_backend_target(req),
                                    req.start.elapsed(),
                                    req.response_status
                                        .and_then(|status| http::StatusCode::from_u16(status).ok())
                                        .or(Some(http::StatusCode::BAD_GATEWAY)),
                                    &err,
                                    None,
                                );
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                            if let (Some(addr), Some(classified)) =
                                (req.backend_addr.as_deref(), classified.as_ref())
                            {
                                Self::log_classified_upstream_failure(
                                    "data_plane",
                                    Some(req.request_id),
                                    req.upstream_name.as_deref(),
                                    addr,
                                    classified,
                                );
                            } else {
                                error!(
                                    "Upstream {} body error: {:?}",
                                    req.backend_addr.as_deref().unwrap_or("?"),
                                    err
                                );
                            }
                        }
                    }
                    req.transition_to_terminal_with_cleanup(
                        TerminalReason::BackendFailed(BackendFailureReason::ResponseStreamAborted),
                        metrics,
                    );
                    terminal = true;
                    break;
                }
                ResponseChunk::Timeout(reason) => {
                    metrics.request_observations().inc_timeout();
                    let _ = crate::runtime::connection::outcome::observe_proxy_error_outcome(
                        metrics,
                        Self::request_outcome_route_target(req),
                        Self::request_outcome_backend_target(req),
                        req.start.elapsed(),
                        req.response_status
                            .and_then(|status| http::StatusCode::from_u16(status).ok())
                            .or(Some(http::StatusCode::SERVICE_UNAVAILABLE)),
                        &ProxyError::Timeout,
                        None,
                    );
                    if !req.response_headers_sent() {
                        let _ = Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::SERVICE_UNAVAILABLE,
                            b"upstream timeout\n",
                        );
                    } else {
                        // The advertised response is incomplete, so a clean FIN would
                        // incorrectly present truncated bytes as a successful response.
                        let _ = impulse_http3_ingress::cancel_response_stream(
                            quic, stream_id, 0x102, // H3_INTERNAL_ERROR
                        );
                    }
                    resilience
                        .adaptive_admission
                        .observe(req.start.elapsed(), true);
                    req.transition_to_terminal_with_cleanup(
                        TerminalReason::TimedOut(reason),
                        metrics,
                    );
                    terminal = true;
                    break;
                }
            }
        }

        terminal
    }
}

#[cfg(test)]
mod tests {
    use impulse_contracts::BoundedRejectionResponse as AdmissionRejectionResponse;
    use quiche::h3::NameValue;

    use super::*;
    use crate::runtime::connection::auth::{
        ExternalAuthChallengeResponse, ExternalAuthDenyResponse, ExternalAuthRedirectResponse,
    };

    #[test]
    fn response_chunk_handoff_wakes_the_owning_thread() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("create runtime");
        let signal = impulse_http3_ingress::ShardWakeSignal::current();
        let (sender, mut receiver) = mpsc::channel(1);

        assert!(runtime.block_on(send_response_chunk(
            &sender,
            Some(&signal),
            ResponseChunk::End,
        )));
        let started = Instant::now();
        std::thread::park_timeout(Duration::from_secs(1));
        assert!(
            started.elapsed() < Duration::from_millis(100),
            "response chunk did not unpark its owner"
        );
        assert!(matches!(receiver.try_recv(), Ok(ResponseChunk::End)));
    }

    fn header_value<'a>(headers: &'a [quiche::h3::Header], name: &[u8]) -> Option<&'a [u8]> {
        headers
            .iter()
            .find(|header| header.name().eq_ignore_ascii_case(name))
            .map(|header| header.value())
    }

    #[test]
    fn precomputed_alt_svc_and_many_response_headers_keep_the_same_wire_values() {
        let mut source = http::HeaderMap::with_capacity(30);
        for index in 0..30 {
            source.insert(
                http::HeaderName::from_bytes(format!("x-bench-{index:02}").as_bytes())
                    .expect("valid test header name"),
                http::HeaderValue::from_str(&format!("value-{index:02}"))
                    .expect("valid test header value"),
            );
        }
        let alt_svc_value = crate::runtime::connection::response::precompute_alt_svc_value(8443);
        let headers: Vec<_> = source
            .iter()
            .map(|(name, value)| (name.as_str().as_bytes().to_vec(), value.as_bytes().to_vec()))
            .collect();
        let wire_headers: Vec<_> = response_headers_for_h3(&headers, Some(&alt_svc_value))
            .map(|(name, value)| quiche::h3::Header::new(name, value))
            .collect();
        let mut expected_wire_headers: Vec<_> = source
            .iter()
            .map(|(name, value)| {
                quiche::h3::Header::new(name.as_str().as_bytes(), value.as_bytes())
            })
            .collect();
        expected_wire_headers.push(quiche::h3::Header::new(
            b"alt-svc",
            b"h3=\":8443\"; ma=86400",
        ));

        assert_eq!(wire_headers, expected_wire_headers);
        assert_eq!(
            header_value(&wire_headers, b"alt-svc"),
            Some(&b"h3=\":8443\"; ma=86400"[..])
        );
        assert_eq!(
            crate::runtime::connection::response::precompute_alt_svc_value(9443),
            b"h3=\":9443\"; ma=86400"[..]
        );
    }

    #[test]
    fn simple_and_overload_local_responses_have_stable_wire_shape() {
        let simple = simple_response_headers(http::StatusCode::BAD_GATEWAY, b"upstream error\n");
        assert_eq!(header_value(&simple, b":status"), Some(&b"502"[..]));
        assert_eq!(
            header_value(&simple, b"content-type"),
            Some(&b"text/plain"[..])
        );
        assert_eq!(header_value(&simple, b"content-length"), Some(&b"15"[..]));

        let overload = overload_response_headers(b"busy\n", 0);
        assert_eq!(header_value(&overload, b":status"), Some(&b"503"[..]));
        assert_eq!(header_value(&overload, b"retry-after"), Some(&b"1"[..]));
        assert_eq!(header_value(&overload, b"content-length"), Some(&b"5"[..]));
    }

    #[test]
    fn admission_rejection_headers_preserve_only_supported_challenge_and_retry_metadata() {
        let auth = AdmissionRejectionResponse {
            status: http::StatusCode::UNAUTHORIZED,
            body: b"auth denied\n",
            www_authenticate: Some("Bearer realm=\"impulse\""),
            retry_after_seconds: None,
        };
        let auth_headers = admission_rejection_headers(&auth);
        assert_eq!(header_value(&auth_headers, b":status"), Some(&b"401"[..]));
        assert_eq!(
            header_value(&auth_headers, b"www-authenticate"),
            Some(&b"Bearer realm=\"impulse\""[..])
        );
        assert_eq!(header_value(&auth_headers, b"retry-after"), None);

        let overload = AdmissionRejectionResponse {
            status: http::StatusCode::SERVICE_UNAVAILABLE,
            body: b"overloaded\n",
            www_authenticate: None,
            retry_after_seconds: Some(0),
        };
        let overload_headers = admission_rejection_headers(&overload);
        assert_eq!(
            header_value(&overload_headers, b":status"),
            Some(&b"503"[..])
        );
        assert_eq!(header_value(&overload_headers, b"www-authenticate"), None);
        assert_eq!(
            header_value(&overload_headers, b"retry-after"),
            Some(&b"1"[..])
        );
    }

    #[test]
    fn response_headers_with_defaults_adds_only_missing_framing_headers() {
        let headers = response_headers_with_defaults(
            http::StatusCode::FORBIDDEN,
            b"denied\n",
            &[
                ("x-auth-reason".to_string(), "policy".to_string()),
                ("content-type".to_string(), "application/json".to_string()),
            ],
        );

        assert_eq!(header_value(&headers, b":status"), Some(&b"403"[..]));
        assert_eq!(
            header_value(&headers, b"content-type"),
            Some(&b"application/json"[..])
        );
        assert_eq!(header_value(&headers, b"content-length"), Some(&b"7"[..]));
        assert_eq!(
            header_value(&headers, b"x-auth-reason"),
            Some(&b"policy"[..])
        );
    }

    #[test]
    fn external_auth_deny_wire_shape_carries_allowed_headers_without_challenge_metadata() {
        let response = ExternalAuthDenyResponse {
            status: http::StatusCode::FORBIDDEN,
            headers: vec![("x-auth-reason".to_string(), "policy".to_string())],
            body: b"denied\n".to_vec(),
        };

        let headers =
            response_headers_with_defaults(response.status, &response.body, &response.headers);

        assert_eq!(header_value(&headers, b":status"), Some(&b"403"[..]));
        assert_eq!(
            header_value(&headers, b"x-auth-reason"),
            Some(&b"policy"[..])
        );
        assert_eq!(header_value(&headers, b"location"), None);
        assert_eq!(header_value(&headers, b"www-authenticate"), None);
    }

    #[test]
    fn external_auth_redirect_wire_shape_emits_location_and_zero_length_body() {
        let response = ExternalAuthRedirectResponse {
            status: http::StatusCode::TEMPORARY_REDIRECT,
            headers: vec![("x-auth-reason".to_string(), "login".to_string())],
            location: "https://login.example.com".to_string(),
        };

        let headers = response_headers_with_defaults_and_extra(
            response.status,
            &[],
            &response.headers,
            Some((http::header::LOCATION.as_str(), response.location.as_str())),
        );

        assert_eq!(header_value(&headers, b":status"), Some(&b"307"[..]));
        assert_eq!(
            header_value(&headers, b"location"),
            Some(&b"https://login.example.com"[..])
        );
        assert_eq!(header_value(&headers, b"content-length"), Some(&b"0"[..]));
        assert_eq!(header_value(&headers, b"www-authenticate"), None);
    }

    #[test]
    fn external_auth_challenge_wire_shape_emits_www_authenticate_with_body_length() {
        let response = ExternalAuthChallengeResponse {
            status: http::StatusCode::UNAUTHORIZED,
            headers: vec![("x-auth-reason".to_string(), "expired".to_string())],
            www_authenticate: "Bearer".to_string(),
            body: b"challenge\n".to_vec(),
        };

        let headers = response_headers_with_defaults_and_extra(
            response.status,
            &response.body,
            &response.headers,
            Some((
                http::header::WWW_AUTHENTICATE.as_str(),
                response.www_authenticate.as_str(),
            )),
        );

        assert_eq!(header_value(&headers, b":status"), Some(&b"401"[..]));
        assert_eq!(
            header_value(&headers, b"x-auth-reason"),
            Some(&b"expired"[..])
        );
        assert_eq!(
            header_value(&headers, b"www-authenticate"),
            Some(&b"Bearer"[..])
        );
        assert_eq!(header_value(&headers, b"content-length"), Some(&b"10"[..]));
    }

    #[test]
    fn external_auth_redirect_and_challenge_headers_match_historical_clone_contract() {
        let redirect = ExternalAuthRedirectResponse {
            status: http::StatusCode::TEMPORARY_REDIRECT,
            headers: vec![("x-auth-reason".to_string(), "login".to_string())],
            location: "https://login.example.com".to_string(),
        };
        let mut historical_redirect_headers = redirect.headers.clone();
        historical_redirect_headers.push((
            http::header::LOCATION.as_str().to_string(),
            redirect.location.clone(),
        ));
        let historical_redirect =
            response_headers_with_defaults(redirect.status, &[], &historical_redirect_headers);
        let current_redirect = response_headers_with_defaults_and_extra(
            redirect.status,
            &[],
            &redirect.headers,
            Some((http::header::LOCATION.as_str(), redirect.location.as_str())),
        );
        assert_eq!(current_redirect, historical_redirect);

        let challenge = ExternalAuthChallengeResponse {
            status: http::StatusCode::UNAUTHORIZED,
            headers: vec![("x-auth-reason".to_string(), "expired".to_string())],
            www_authenticate: "Bearer".to_string(),
            body: b"challenge\n".to_vec(),
        };
        let mut historical_challenge_headers = challenge.headers.clone();
        historical_challenge_headers.push((
            http::header::WWW_AUTHENTICATE.as_str().to_string(),
            challenge.www_authenticate.clone(),
        ));
        let historical_challenge = response_headers_with_defaults(
            challenge.status,
            &challenge.body,
            &historical_challenge_headers,
        );
        let current_challenge = response_headers_with_defaults_and_extra(
            challenge.status,
            &challenge.body,
            &challenge.headers,
            Some((
                http::header::WWW_AUTHENTICATE.as_str(),
                challenge.www_authenticate.as_str(),
            )),
        );
        assert_eq!(current_challenge, historical_challenge);
    }

    #[test]
    fn deferred_response_start_chunk_moves_headers_only_for_deferred_metadata() {
        let deferred = Http3Service::into_deferred_response_start_chunk(ResponseStartMetadata {
            status: http::StatusCode::OK,
            headers: vec![(b"x-test".to_vec(), b"1".to_vec())],
            alt_svc_value: Some(Bytes::from_static(b"h3=\":8443\"; ma=86400")),
            headers_deferred: true,
        });
        let immediate = Http3Service::into_deferred_response_start_chunk(ResponseStartMetadata {
            status: http::StatusCode::OK,
            headers: vec![(b"x-test".to_vec(), b"1".to_vec())],
            alt_svc_value: None,
            headers_deferred: false,
        });

        match deferred {
            Some(ResponseChunk::Start {
                status,
                headers,
                alt_svc_value,
            }) => {
                assert_eq!(status, http::StatusCode::OK);
                assert_eq!(headers, vec![(b"x-test".to_vec(), b"1".to_vec())]);
                assert_eq!(
                    alt_svc_value.as_deref(),
                    Some(&b"h3=\":8443\"; ma=86400"[..])
                );
            }
            _ => panic!("deferred metadata must produce a start chunk"),
        }
        assert!(immediate.is_none());
    }

    #[test]
    fn cancelled_compression_scope_records_partial_stream_bytes() {
        let metrics = Arc::new(Metrics::default());
        {
            let mut accounting = ResponseCompressionByteMetrics {
                metrics: Arc::clone(&metrics),
                input: 0,
                output: 0,
            };
            accounting.input = 4_096;
            accounting.output = 512;
        }

        let rendered = metrics.render_prometheus();
        assert!(rendered.contains("impulse_response_compression_input_bytes_total 4096\n"));
        assert!(rendered.contains("impulse_response_compression_output_bytes_total 512\n"));
    }
}
