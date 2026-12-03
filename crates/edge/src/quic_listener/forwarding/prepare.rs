use std::{borrow::Cow, collections::VecDeque, convert::Infallible};

use http_body_util::Full;
use impulse_contracts::{
    BoundedRejectionResponse as AdmissionRejectionResponse, IngressProtocol, PluginHeaderMutation,
    PluginRejection, RequestDecision as AdmissionPolicyDecision,
};
#[cfg(feature = "external-auth")]
use impulse_plugins::CompiledAsyncRequestPlugin;
use impulse_plugins::ExternalAuthInput;
use smallvec::SmallVec;

use super::{
    auth::{AuthStart, observe_external_auth_plugin_completion, start_external_auth_task},
    resolve::{
        ForwardTargetResolution, ForwardTargetResolutionInput, ResolutionContext,
        ResolutionObservation, TargetResolutionRequest,
    },
    *,
};
use crate::{
    edge_core::{
        request_completion::RequestCompletion,
        request_execution::{
            EdgeRequestService, PluginRequestExecutionInput, PluginRequestExecutionOutcome,
            PluginRequestExecutionState, PluginTerminalObservation, RequestExecutionInput,
        },
    },
    runtime::connection::{
        auth::{
            ExternalAuthCompletion, ExternalAuthFailureDisposition, ExternalAuthTaskConfig,
            PendingHeaderMutation, PendingHeaderOverride, apply_auth_request_mutations,
            evaluate_external_auth_completion, pending_header_override,
        },
        outcome::{
            AdmissionOutcomeClass, BackendOutcomeTarget, RouteOutcomeTarget,
            observe_admission_outcome,
        },
        request::{PendingForward, RequestEnvelope},
        stream::{
            AwaitingAuthState, DispatchReadyState, RequestBodyRuntime, RequestContext,
            RequestIntakeState, RequestMode, RequestTracingState, RoutingSnapshot,
        },
    },
};

fn translate_http3_request_headers(
    headers: &[quiche::h3::Header],
) -> Result<http::HeaderMap, ProxyError> {
    let mut translated = http::HeaderMap::with_capacity(headers.len());
    for header in headers {
        if header.name().starts_with(b":") {
            continue;
        }
        let name = http::HeaderName::from_bytes(header.name())
            .map_err(|_| impulse_errors::BridgeError::InvalidHeader)?;
        let value = http::HeaderValue::from_bytes(header.value())
            .map_err(|_| impulse_errors::BridgeError::InvalidHeader)?;
        translated.append(name, value);
    }
    Ok(translated)
}

pub(super) struct IntakeRequestCandidate {
    pub(super) state: RequestIntakeState,
}

impl IntakeRequestCandidate {
    fn request_id(&self) -> u64 {
        self.state.context.request_id
    }
}

pub(super) struct DispatchReadyCandidate {
    pub(super) state: DispatchReadyState,
    pub(super) routing: RoutingSnapshot,
    pub(super) upstream_pool: Arc<RwLock<UpstreamPool>>,
}

impl DispatchReadyCandidate {
    fn request_id(&self) -> u64 {
        self.state.context.request_id
    }

    fn upstream_name(&self) -> &str {
        &self.routing.upstream_name
    }

    fn backend_addr(&self) -> &str {
        &self.routing.backend_addr
    }

    fn backend_index(&self) -> usize {
        self.routing.backend_index
    }

    fn into_dispatch_ready_envelope(
        self,
        routing_transparency_enabled: bool,
        routing_transparency_include_reason: bool,
        routing_transparency_expose_header: bool,
        routing_transparency_header_name: String,
        access_log: impulse_config::config::AccessLog,
    ) -> RequestEnvelope {
        RequestEnvelope::from_dispatch_ready_state(
            self.state,
            self.upstream_pool,
            routing_transparency_enabled,
            routing_transparency_include_reason,
            routing_transparency_expose_header,
            routing_transparency_header_name,
            access_log,
            0,
            None,
        )
    }

    #[allow(clippy::too_many_arguments)]
    fn into_awaiting_auth_envelope(
        self,
        routing_transparency_enabled: bool,
        routing_transparency_include_reason: bool,
        routing_transparency_expose_header: bool,
        routing_transparency_header_name: String,
        access_log: impulse_config::config::AccessLog,
        auth: AuthStart,
        auth_disposition: ExternalAuthFailureDisposition,
    ) -> RequestEnvelope {
        let AuthStart {
            rx: auth_result_rx,
            abort: auth_abort,
            started_at: auth_started_at,
            deadline: auth_deadline,
        } = auth;
        let DispatchReadyState {
            context,
            routing,
            request_mode,
            request_body,
            request_body_runtime,
            pending_forward,
        } = self.state;

        RequestEnvelope::from_awaiting_auth_state(
            AwaitingAuthState {
                context,
                routing,
                request_mode,
                request_body,
                request_body_runtime,
                pending_forward,
                auth_result_rx,
                auth_abort,
                auth_started_at,
                auth_deadline,
                auth_disposition,
            },
            self.upstream_pool,
            routing_transparency_enabled,
            routing_transparency_include_reason,
            routing_transparency_expose_header,
            routing_transparency_header_name,
            access_log,
            0,
            None,
        )
    }
}

pub(super) struct ExternalAuthCandidate {
    pub(super) request: DispatchReadyCandidate,
    pub(super) external_auth: ExternalAuthInput,
}

pub(super) struct LocalRejectionCandidate {
    pub(super) response: LocalRejectionResponse,
}

pub(super) enum LocalRejectionResponse {
    Admission(AdmissionRejectionResponse),
    Plugin(PluginRejection),
}

pub(super) enum PreAdmissionNextState {
    LocallyRejected(LocalRejectionCandidate),
    RequiresExternalAuth(Box<ExternalAuthCandidate>),
    ReadyForPostAuthAdmission(Box<DispatchReadyCandidate>),
}

pub(super) struct StartedRequestEnvelope {
    pub(super) envelope: RequestEnvelope,
    pub(super) should_materialize_forward: bool,
}

/// The parsed HTTP request-line/header inputs needed to build a request intake.
pub(super) struct IntakeRequestDescriptor<'a> {
    pub(super) request_id: u64,
    pub(super) quic_trace_seed: u64,
    pub(super) request_start: Instant,
    pub(super) method: &'a str,
    pub(super) path: &'a str,
    pub(super) authority: Option<&'a str>,
    pub(super) headers: &'a [quiche::h3::Header],
    pub(super) content_length: Option<usize>,
    pub(super) tunnel_mode: TunnelMode,
    pub(super) tracing_enabled: bool,
}

pub(super) struct RequestRoutingInput<'a> {
    pub(super) peer_address: SocketAddr,
    pub(super) sticky_cid_key: &'a str,
    pub(super) intake: IntakeRequestDescriptor<'a>,
}

/// Request-scoped configuration applied when finalizing the request envelope.
pub(in crate::quic_listener) struct RequestFinalizationConfig {
    pub(in crate::quic_listener) routing_transparency_enabled: bool,
    pub(in crate::quic_listener) routing_transparency_include_reason: bool,
    pub(in crate::quic_listener) routing_transparency_expose_header: bool,
    pub(in crate::quic_listener) routing_transparency_header_name: String,
    pub(in crate::quic_listener) access_log: impulse_config::config::AccessLog,
    pub(in crate::quic_listener) backend_total_request_timeout: Duration,
}

impl PendingForward {
    pub(super) fn original_request_headers(&self) -> &[quiche::h3::Header] {
        self.headers.as_ref()
    }

    pub(super) fn declares_request_trailers(&self) -> bool {
        self.original_request_headers()
            .iter()
            .any(|header| header.name().eq_ignore_ascii_case(b"trailer"))
    }

    pub(super) fn policy_header(&self, name: &str) -> Option<&[u8]> {
        let name = name.as_bytes();
        match pending_header_override(self.auth_header_mutations.as_deref(), name) {
            PendingHeaderOverride::Value(value) => return Some(value),
            PendingHeaderOverride::Removed => return None,
            PendingHeaderOverride::Unchanged => {}
        }

        self.original_request_headers()
            .iter()
            .find(|header| header.name().eq_ignore_ascii_case(name))
            .map(|header| header.value())
    }

    fn request_headers_cow(&self) -> Cow<'_, [quiche::h3::Header]> {
        let Some(mutations) = self.auth_header_mutations.as_deref() else {
            return Cow::Borrowed(self.original_request_headers());
        };

        let mut headers = self.original_request_headers().to_vec();
        apply_auth_request_mutations(&mut headers, mutations);
        Cow::Owned(headers)
    }

    pub(super) fn request_headers_read_only(&self) -> Cow<'_, [quiche::h3::Header]> {
        self.request_headers_cow()
    }

    fn request_headers_for_http1_websocket_tunnel(&self) -> Cow<'_, [quiche::h3::Header]> {
        impulse_http3_ingress::adapt_h1_websocket_headers(self.request_headers_cow())
    }

    #[cfg(test)]
    pub(super) fn owned_request_headers(&self) -> Vec<quiche::h3::Header> {
        self.request_headers_cow().into_owned()
    }

    fn request_build_target<'a>(
        &'a self,
        endpoint: &'a BackendEndpoint,
    ) -> impulse_bridge::request::RequestBuildTarget<'a> {
        crate::runtime::subsystem_mapping::bridge_request_target(
            endpoint,
            &self.host_policy,
            &self.forwarded_header_policy,
        )
    }

    fn request_build_input<'a>(
        &'a self,
        method: &'a str,
        headers: http::HeaderMap,
        policy_header_mutations: &'a [impulse_bridge::request::RequestHeaderMutationRef<'a>],
        websocket_extended_connect: bool,
        body: BoxBody<Bytes, Infallible>,
        content_length: Option<usize>,
    ) -> impulse_bridge::http3::RequestBuildInput<'a, BoxBody<Bytes, Infallible>> {
        impulse_bridge::http3::RequestBuildInput {
            method,
            path: &self.path,
            authority: self.authority.as_deref(),
            headers: Cow::Owned(headers),
            policy_header_mutations,
            websocket_extended_connect,
            body,
            body_mode:
                impulse_bridge::http3::RequestBuildInput::<BoxBody<Bytes, Infallible>>::body_mode_for_length(content_length),
            trace: impulse_bridge::request::RequestTraceContext {
                request_id: self.request_id,
                traceparent: None,
                trace_id: self.trace_id,
                span_id: self.span_id,
            },
            forwarded: impulse_bridge::request::RequestForwardedContext {
                client_addr: self.client_addr,
            },
        }
    }

    fn request_header_mutation_refs(
        &self,
    ) -> Option<SmallVec<[impulse_bridge::request::RequestHeaderMutationRef<'_>; 8]>> {
        self.auth_header_mutations.as_deref().map(|mutations| {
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
                .collect()
        })
    }

    pub(super) fn build_request(
        &self,
        endpoint: &BackendEndpoint,
        body: BoxBody<Bytes, Infallible>,
        content_length: Option<usize>,
    ) -> Result<Request<BoxBody<Bytes, Infallible>>, ProxyError> {
        let auth_header_mutations = self.request_header_mutation_refs();
        let source_headers = self.original_request_headers();
        let websocket_extended_connect =
            impulse_bridge::websocket::h3_websocket_tunnel_requested(&self.method, source_headers);
        let headers = translate_http3_request_headers(source_headers)?;
        if endpoint.scheme() == BackendScheme::Http {
            impulse_bridge::http3::build_h1_request(
                self.request_build_target(endpoint),
                self.request_build_input(
                    &self.method,
                    headers,
                    auth_header_mutations.as_deref().unwrap_or_default(),
                    websocket_extended_connect,
                    body,
                    content_length,
                ),
            )
            .map_err(ProxyError::from)
        } else {
            impulse_bridge::http3::build_h2_request_for_target(
                self.request_build_target(endpoint),
                self.request_build_input(
                    &self.method,
                    headers,
                    auth_header_mutations.as_deref().unwrap_or_default(),
                    websocket_extended_connect,
                    body,
                    content_length,
                ),
            )
            .map_err(ProxyError::from)
        }
    }

    pub(super) fn build_bodyless_request(
        &self,
        endpoint: &BackendEndpoint,
    ) -> Result<Request<BoxBody<Bytes, Infallible>>, ProxyError> {
        self.build_request(endpoint, BoxBody::new(Full::new(Bytes::new())), Some(0))
    }

    pub(super) fn build_http1_websocket_tunnel_request(
        &self,
        endpoint: &BackendEndpoint,
    ) -> Result<Request<BoxBody<Bytes, Infallible>>, ProxyError> {
        let request_headers = self.request_headers_for_http1_websocket_tunnel();
        let request_headers = translate_http3_request_headers(request_headers.as_ref())?;

        impulse_bridge::http3::build_h1_request(
            self.request_build_target(endpoint),
            self.request_build_input(
                impulse_http3_ingress::adapt_h1_websocket_method(
                    TunnelMode::Websocket,
                    &self.method,
                ),
                request_headers,
                &[],
                false,
                BoxBody::new(Full::new(Bytes::new())),
                None,
            ),
        )
        .map_err(ProxyError::from)
    }
}

impl Http3Service {
    fn build_request_intake(descriptor: IntakeRequestDescriptor<'_>) -> IntakeRequestCandidate {
        let IntakeRequestDescriptor {
            request_id,
            quic_trace_seed,
            request_start,
            method,
            path,
            authority,
            headers,
            content_length,
            tunnel_mode,
            tracing_enabled,
        } = descriptor;
        let request_mode = RequestMode::from_intake(tunnel_mode, method, content_length);
        let incoming_traceparent =
            extract_header_value(headers, b"traceparent").and_then(parse_traceparent);
        let trace_id = incoming_traceparent
            .as_ref()
            .map(|(trace_id, _)| *trace_id)
            .or_else(|| tracing_enabled.then(|| generated_trace_id(quic_trace_seed, request_id)));
        let span_id = trace_id.as_ref().map(|_| generated_span_id(request_id));
        let trace_span = trace_id
            .as_ref()
            .zip(span_id.as_ref())
            .map(|(trace_id, span_id)| {
                info_span!(
                    "impulse.request",
                    request_id = request_id,
                    trace_id = %trace_id,
                    span_id = %span_id,
                    method = %method,
                    path = %path
                )
            });

        IntakeRequestCandidate {
            state: RequestIntakeState {
                context: RequestContext {
                    request_id,
                    tracing: trace_id.zip(span_id).map(|_| RequestTracingState {
                        trace_id,
                        span_id,
                        span: trace_span.clone(),
                    }),
                    method: method.to_string(),
                    path: path.to_string(),
                    authority: authority.map(str::to_string),
                    start: request_start,
                    total_request_deadline: request_start,
                    completion: RequestCompletion::default(),
                },
                request_mode,
                request_body: request_mode.initial_body_state(),
            },
        }
    }

    fn build_dispatch_ready_candidate(
        intake: IntakeRequestCandidate,
        routing: RoutingSnapshot,
        upstream_pool: Arc<RwLock<UpstreamPool>>,
        pending_forward: Arc<PendingForward>,
    ) -> DispatchReadyCandidate {
        let RequestIntakeState {
            context,
            request_mode,
            request_body,
        } = intake.state;
        let last_body_activity = context.start;
        DispatchReadyCandidate {
            state: DispatchReadyState {
                context,
                routing: routing.clone(),
                request_mode,
                request_body,
                request_body_runtime: (!request_mode.bodyless_mode()).then(|| RequestBodyRuntime {
                    body_buf: VecDeque::new(),
                    body_buf_bytes: 0,
                    body_bytes_received: 0,
                    last_body_activity,
                    request_fin_received: request_body.request_fin_received(),
                }),
                pending_forward,
            },
            routing,
            upstream_pool,
        }
    }

    fn pending_plugin_header_mutation(mutation: &PluginHeaderMutation) -> PendingHeaderMutation {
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

    fn apply_plugin_terminal_observation(
        metrics: &Metrics,
        observation: PluginTerminalObservation,
    ) -> AdmissionOutcomeClass {
        match observation {
            PluginTerminalObservation::AuthDenied => {
                metrics.policy_observations().inc_policy_denied();
                AdmissionOutcomeClass::AuthDenied
            }
            PluginTerminalObservation::RateLimited => {
                metrics.policy_observations().inc_request_rate_limited();
                AdmissionOutcomeClass::RateLimited
            }
            PluginTerminalObservation::QuotaDenied => {
                metrics.policy_observations().inc_request_rate_limited();
                AdmissionOutcomeClass::QuotaDenied
            }
            PluginTerminalObservation::Failed => AdmissionOutcomeClass::Failed { timed_out: false },
        }
    }

    pub(super) fn prepare_request_for_auth(
        stream_id: u64,
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        request: RequestRoutingInput<'_>,
        shared_ctx: &ForwardingSharedCtx<'_>,
    ) -> Result<Option<PreAdmissionNextState>, quiche::h3::Error> {
        let RequestRoutingInput {
            peer_address,
            sticky_cid_key,
            intake,
        } = request;
        let IntakeRequestDescriptor {
            request_id,
            quic_trace_seed,
            request_start,
            method,
            path,
            authority,
            headers,
            content_length,
            tunnel_mode,
            tracing_enabled,
        } = intake;
        let metrics = shared_ctx.metrics.as_ref();
        let resilience = shared_ctx.resilience;
        let resolution_context = ResolutionContext::new(
            shared_ctx.pingora_load_balancing,
            &shared_ctx.runtime_generation.backend_endpoints_by_id,
            shared_ctx.generation,
            metrics,
            shared_ctx.worker_slot,
        );
        let intake = Self::build_request_intake(IntakeRequestDescriptor {
            request_id,
            quic_trace_seed,
            request_start,
            method,
            path,
            authority,
            headers,
            content_length,
            tunnel_mode,
            tracing_enabled,
        });
        let lb_header_lookup = |name: &str| {
            headers
                .iter()
                .find(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
                .and_then(|header| std::str::from_utf8(header.value()).ok())
        };
        let plugin_header_lookup = |name: &str| {
            headers
                .iter()
                .find(|header| header.name().eq_ignore_ascii_case(name.as_bytes()))
                .map(|header| header.value())
        };
        let request_service = EdgeRequestService::new(shared_ctx.runtime_generation, metrics);
        let body_replayable = intake.state.request_mode.bodyless_mode();
        let Some(execution) =
            request_service.execute_ingress_plugins_ready(PluginRequestExecutionInput {
                request: RequestExecutionInput {
                    method,
                    path,
                    authority,
                    peer_address,
                },
                request_id: intake.request_id(),
                generation: shared_ctx.generation,
                ingress_protocol: IngressProtocol::Http3,
                headers: Some(&plugin_header_lookup),
                #[cfg(feature = "external-auth")]
                external_auth_headers: None,
                has_body: !body_replayable,
                body_replayable,
            })
        else {
            intake.state.context.completion.complete();
            Self::send_simple_response(
                h3,
                quic,
                stream_id,
                http::StatusCode::INTERNAL_SERVER_ERROR,
                b"plugin execution unavailable\n",
            )?;
            return Ok(None);
        };
        let resolved = execution
            .map_err(|error| {
                let error = Self::request_resolution_error(error);
                Self::observe_route_resolution_failure(
                    &TargetResolutionRequest::new(
                        method,
                        path,
                        authority,
                        Some(sticky_cid_key),
                        Some(&lb_header_lookup),
                    ),
                    &error,
                    metrics,
                    request_start.elapsed(),
                );
                error
            })
            .and_then(|execution| {
                let PluginRequestExecutionState {
                    route,
                    policy,
                    outcome,
                } = execution;
                let plugin_plan = Arc::clone(&route.runtime.plugin_plan);
                Self::resolve_forwarding_target(ForwardTargetResolutionInput {
                    request: TargetResolutionRequest::new(
                        method,
                        path,
                        authority,
                        Some(sticky_cid_key),
                        Some(&lb_header_lookup),
                    ),
                    route,
                    context: resolution_context,
                    observation: ResolutionObservation::new(metrics, request_start.elapsed()),
                })
                .map(|target| PluginRequestExecutionState {
                    route: target,
                    policy,
                    outcome,
                })
                .map(|resolved| (resolved, plugin_plan))
            });

        let prepared = match resolved {
            Ok((
                PluginRequestExecutionState {
                    route:
                        ForwardTargetResolution {
                            route_id,
                            upstream_id,
                            upstream_name,
                            upstream_pool,
                            route_path_len,
                            route_host_specific,
                            route_reason,
                            backend_id,
                            backend_addr,
                            backend_index,
                            transport_identity,
                            backend_lb,
                            lb_key,
                        },
                    policy: resolved_policy,
                    outcome,
                },
                plugin_plan,
            )) => {
                let routing = RoutingSnapshot {
                    route_id,
                    upstream_id,
                    backend_id,
                    backend_addr: backend_addr.clone(),
                    backend_index,
                    upstream_name: upstream_name.clone(),
                    route_reason,
                    route_path_len,
                    route_host_specific,
                    backend_lb: Some(backend_lb.clone()),
                };
                // Brownout is route-independent resilience state; keep the gauge
                // current even on routes without plugins (single atomic store).
                metrics
                    .policy_observations()
                    .set_brownout_active(resilience.brownout.is_active());
                let (admission, plugin_mutations) = match outcome {
                    PluginRequestExecutionOutcome::Admitted {
                        admission,
                        mutations,
                    } => (admission, mutations),
                    PluginRequestExecutionOutcome::Rejected {
                        rejection,
                        observation,
                    } => {
                        let outcome = Self::apply_plugin_terminal_observation(metrics, observation);
                        let _ = intake.state.context.completion.complete_with(|| {
                            observe_admission_outcome(
                                metrics,
                                RouteOutcomeTarget {
                                    route: &upstream_name,
                                },
                                Some(BackendOutcomeTarget {
                                    upstream: &upstream_name,
                                    backend_addr: Some(backend_addr.as_str()),
                                    backend_index: Some(backend_index),
                                }),
                                request_start.elapsed(),
                                rejection.status(),
                                outcome,
                            )
                        });
                        return Ok(Some(PreAdmissionNextState::LocallyRejected(
                            LocalRejectionCandidate {
                                response: LocalRejectionResponse::Plugin(rejection),
                            },
                        )));
                    }
                    PluginRequestExecutionOutcome::AlreadyExecuted => {
                        intake.state.context.completion.complete();
                        Self::send_simple_response(
                            h3,
                            quic,
                            stream_id,
                            http::StatusCode::INTERNAL_SERVER_ERROR,
                            b"internal proxy error\n",
                        )?;
                        return Ok(None);
                    }
                };
                let rejection_response = admission.rejection_response();
                match admission {
                    AdmissionPolicyDecision::AdmitReady => {}
                    AdmissionPolicyDecision::Unauthorized(_) => {
                        metrics.policy_observations().inc_policy_denied();
                        let _ = intake.state.context.completion.complete_with(|| {
                            observe_admission_outcome(
                                metrics,
                                RouteOutcomeTarget {
                                    route: &upstream_name,
                                },
                                Some(BackendOutcomeTarget {
                                    upstream: &upstream_name,
                                    backend_addr: Some(backend_addr.as_str()),
                                    backend_index: Some(backend_index),
                                }),
                                request_start.elapsed(),
                                http::StatusCode::UNAUTHORIZED,
                                AdmissionOutcomeClass::AuthDenied,
                            )
                        });
                        warn!(
                            "admission denied: upstream={} reason=auth_denied",
                            upstream_name
                        );
                        let Some(response) = rejection_response.as_ref() else {
                            warn!(
                                "admission rejection response missing: upstream={} reason=auth_denied",
                                upstream_name
                            );
                            Self::send_simple_response(
                                h3,
                                quic,
                                stream_id,
                                http::StatusCode::INTERNAL_SERVER_ERROR,
                                b"internal proxy error\n",
                            )?;
                            return Ok(None);
                        };
                        return Ok(Some(PreAdmissionNextState::LocallyRejected(
                            LocalRejectionCandidate {
                                response: LocalRejectionResponse::Admission(response.clone()),
                            },
                        )));
                    }
                    AdmissionPolicyDecision::RateLimited(decision) => {
                        metrics.policy_observations().inc_request_rate_limited();
                        let _ = intake.state.context.completion.complete_with(|| {
                            observe_admission_outcome(
                                metrics,
                                RouteOutcomeTarget {
                                    route: &upstream_name,
                                },
                                Some(BackendOutcomeTarget {
                                    upstream: &upstream_name,
                                    backend_addr: Some(backend_addr.as_str()),
                                    backend_index: Some(backend_index),
                                }),
                                request_start.elapsed(),
                                http::StatusCode::TOO_MANY_REQUESTS,
                                AdmissionOutcomeClass::RateLimited,
                            )
                        });
                        warn!(
                            "admission denied: upstream={} reason=rate_limited rule={}",
                            decision.route, decision.rule_name
                        );
                        let Some(response) = rejection_response.as_ref() else {
                            warn!(
                                "admission rejection response missing: upstream={} reason=rate_limited",
                                upstream_name
                            );
                            Self::send_simple_response(
                                h3,
                                quic,
                                stream_id,
                                http::StatusCode::INTERNAL_SERVER_ERROR,
                                b"internal proxy error\n",
                            )?;
                            return Ok(None);
                        };
                        return Ok(Some(PreAdmissionNextState::LocallyRejected(
                            LocalRejectionCandidate {
                                response: LocalRejectionResponse::Admission(response.clone()),
                            },
                        )));
                    }
                    AdmissionPolicyDecision::Overloaded(decision) => {
                        let _ = intake.state.context.completion.complete_with(|| {
                            observe_admission_outcome(
                                metrics,
                                RouteOutcomeTarget {
                                    route: &upstream_name,
                                },
                                Some(BackendOutcomeTarget {
                                    upstream: &upstream_name,
                                    backend_addr: Some(backend_addr.as_str()),
                                    backend_index: Some(backend_index),
                                }),
                                request_start.elapsed(),
                                http::StatusCode::SERVICE_UNAVAILABLE,
                                AdmissionOutcomeClass::OverloadShed {
                                    reason: Some(
                                        crate::quic_listener::admission::overload_metrics_reason(
                                            decision.reason,
                                        ),
                                    ),
                                },
                            )
                        });
                        let Some(response) = rejection_response.as_ref() else {
                            warn!(
                                "admission rejection response missing: upstream={} reason=overloaded",
                                upstream_name
                            );
                            Self::send_simple_response(
                                h3,
                                quic,
                                stream_id,
                                http::StatusCode::INTERNAL_SERVER_ERROR,
                                b"internal proxy error\n",
                            )?;
                            return Ok(None);
                        };
                        resilience
                            .adaptive_admission
                            .observe(request_start.elapsed(), true);
                        return Ok(Some(PreAdmissionNextState::LocallyRejected(
                            LocalRejectionCandidate {
                                response: LocalRejectionResponse::Admission(response.clone()),
                            },
                        )));
                    }
                }

                let request_id = intake.request_id();
                let pending_forward = Arc::new(PendingForward {
                    method: Arc::<str>::from(method),
                    path: Arc::<str>::from(path),
                    authority: authority.map(Arc::<str>::from),
                    headers: Arc::new(headers.to_vec()),
                    route_id,
                    upstream_id,
                    upstream_name: Arc::clone(&upstream_name),
                    route_reason,
                    route_path_len,
                    route_host_specific,
                    backend_id,
                    backend_addr: Arc::<str>::from(backend_addr.as_str()),
                    backend_index,
                    transport_identity,
                    backend_lb: Some(Arc::<str>::from(backend_lb.as_str())),
                    lb_key: Arc::<str>::from(lb_key.as_str()),
                    client_addr: peer_address,
                    request_id,
                    trace_id: intake
                        .state
                        .context
                        .tracing
                        .as_ref()
                        .and_then(|tracing| tracing.trace_id),
                    span_id: intake
                        .state
                        .context
                        .tracing
                        .as_ref()
                        .and_then(|tracing| tracing.span_id),
                    host_policy: resolved_policy.host_policy,
                    forwarded_header_policy: resolved_policy.forwarded_header_policy,
                    plugin_plan: Arc::clone(&plugin_plan),
                    auth_header_mutations: plugin_mutations.map(|mutations| {
                        mutations
                            .iter()
                            .map(Self::pending_plugin_header_mutation)
                            .collect()
                    }),
                });
                let dispatch_ready = Self::build_dispatch_ready_candidate(
                    intake,
                    routing,
                    upstream_pool,
                    pending_forward,
                );

                #[cfg(feature = "external-auth")]
                let external_auth =
                    plugin_plan
                        .async_request_gate()
                        .iter()
                        .find_map(|plugin| match plugin {
                            CompiledAsyncRequestPlugin::ExternalAuth(input) => Some(input.clone()),
                            #[cfg(feature = "quota")]
                            CompiledAsyncRequestPlugin::Quota(_) => None,
                        });
                #[cfg(not(feature = "external-auth"))]
                let external_auth: Option<ExternalAuthInput> = None;
                Some(match external_auth {
                    Some(external_auth) => PreAdmissionNextState::RequiresExternalAuth(Box::new(
                        ExternalAuthCandidate {
                            request: dispatch_ready,
                            external_auth,
                        },
                    )),
                    None => {
                        PreAdmissionNextState::ReadyForPostAuthAdmission(Box::new(dispatch_ready))
                    }
                })
            }
            Err(err) => {
                intake.state.context.completion.complete();
                let (status, body): (http::StatusCode, &[u8]) = match &err {
                    ProxyError::Bridge(_) => (http::StatusCode::BAD_REQUEST, b"invalid request\n"),
                    ProxyError::Transport(_)
                    | ProxyError::RequestTransport(_)
                    | ProxyError::Pool(_) => Self::route_resolution_error_response(&err),
                    _ => (
                        http::StatusCode::INTERNAL_SERVER_ERROR,
                        b"internal proxy error\n",
                    ),
                };
                Self::send_simple_response(h3, quic, stream_id, status, body)?;
                resilience
                    .adaptive_admission
                    .observe(request_start.elapsed(), true);
                None
            }
        };

        Ok(prepared)
    }

    pub(super) fn start_request_auth(
        stream_id: u64,
        h3: &mut quiche::h3::Connection,
        quic: &mut quiche::Connection,
        request_start: Instant,
        metrics: &Metrics,
        runtime_generation: &crate::runtime::generation::RuntimeGenerationState,
        pre_auth: PreAdmissionNextState,
        finalization: RequestFinalizationConfig,
    ) -> Result<Option<StartedRequestEnvelope>, quiche::h3::Error> {
        let RequestFinalizationConfig {
            routing_transparency_enabled,
            routing_transparency_include_reason,
            routing_transparency_expose_header,
            routing_transparency_header_name,
            access_log,
            backend_total_request_timeout,
        } = finalization;
        match pre_auth {
            PreAdmissionNextState::LocallyRejected(rejection) => {
                match rejection.response {
                    LocalRejectionResponse::Admission(response) => {
                        Self::send_admission_rejection_response(h3, quic, stream_id, &response)?;
                    }
                    LocalRejectionResponse::Plugin(response) => {
                        Self::send_plugin_rejection_response(h3, quic, stream_id, &response)?;
                    }
                }
                Ok(None)
            }
            PreAdmissionNextState::ReadyForPostAuthAdmission(request) => {
                let mut request = *request;
                request.state.context.total_request_deadline =
                    request.state.context.start + backend_total_request_timeout;
                Ok(Some(StartedRequestEnvelope {
                    envelope: request.into_dispatch_ready_envelope(
                        routing_transparency_enabled,
                        routing_transparency_include_reason,
                        routing_transparency_expose_header,
                        routing_transparency_header_name.clone(),
                        access_log,
                    ),
                    should_materialize_forward: true,
                }))
            }
            PreAdmissionNextState::RequiresExternalAuth(request) => {
                let mut request = *request;
                request.request.state.context.total_request_deadline =
                    request.request.state.context.start + backend_total_request_timeout;
                let external_auth =
                    crate::runtime::connection::auth::external_auth_policy_from_plugin(
                        &request.external_auth,
                    );
                let auth_disposition =
                    ExternalAuthTaskConfig::from_external_auth(&external_auth).disposition;
                let pending_forward = Arc::clone(&request.request.state.pending_forward);
                let auth_started_at = metrics.detailed_plugin_timing_enabled().then(Instant::now);
                let auth_start = match start_external_auth_task(
                    pending_forward,
                    external_auth,
                    runtime_generation,
                ) {
                    Ok(start) => Some(start),
                    Err(err) => {
                        observe_external_auth_plugin_completion(
                            metrics,
                            impulse_contracts::PluginExecutionOutcome::Fail,
                            auth_started_at,
                        );
                        match evaluate_external_auth_completion(Err(err), auth_disposition) {
                            ExternalAuthCompletion::FailOpen { timed_out, error } => {
                                metrics.policy_observations().inc_external_auth_error();
                                if timed_out {
                                    warn!(
                                        "external auth failed open: request_id={} upstream={} reason=auth_timeout",
                                        request.request.request_id(),
                                        request.request.upstream_name()
                                    );
                                } else if let Some(error) = error {
                                    warn!(
                                        "external auth failed open: request_id={} upstream={} reason=auth_unavailable detail={:?}",
                                        request.request.request_id(),
                                        request.request.upstream_name(),
                                        error
                                    );
                                }
                                None
                            }
                            ExternalAuthCompletion::Reject {
                                status,
                                body,
                                timed_out,
                                error,
                            } => {
                                metrics.policy_observations().inc_external_auth_error();
                                let _ = observe_admission_outcome(
                                    metrics,
                                    RouteOutcomeTarget {
                                        route: request.request.upstream_name(),
                                    },
                                    Some(BackendOutcomeTarget {
                                        upstream: request.request.upstream_name(),
                                        backend_addr: Some(request.request.backend_addr()),
                                        backend_index: Some(request.request.backend_index()),
                                    }),
                                    request_start.elapsed(),
                                    status,
                                    AdmissionOutcomeClass::Failed { timed_out },
                                );
                                if let Some(error) = error {
                                    error!(
                                        "admission denied: request_id={} upstream={} reason=auth_unavailable detail={:?}",
                                        request.request.request_id(),
                                        request.request.upstream_name(),
                                        error
                                    );
                                } else {
                                    error!(
                                        "admission denied: request_id={} upstream={} reason=auth_unavailable",
                                        request.request.request_id(),
                                        request.request.upstream_name()
                                    );
                                }
                                Self::send_simple_response(h3, quic, stream_id, status, body)?;
                                return Ok(None);
                            }
                            ExternalAuthCompletion::Allow { .. }
                            | ExternalAuthCompletion::Respond(_) => {
                                unreachable!(
                                    "startup failure must resolve to fail-open or rejection"
                                )
                            }
                        }
                    }
                };
                let should_materialize_forward = auth_start.is_none();
                let envelope = if let Some(start) = auth_start {
                    request.request.into_awaiting_auth_envelope(
                        routing_transparency_enabled,
                        routing_transparency_include_reason,
                        routing_transparency_expose_header,
                        routing_transparency_header_name,
                        access_log,
                        start,
                        auth_disposition,
                    )
                } else {
                    request.request.into_dispatch_ready_envelope(
                        routing_transparency_enabled,
                        routing_transparency_include_reason,
                        routing_transparency_expose_header,
                        routing_transparency_header_name,
                        access_log,
                    )
                };
                Ok(Some(StartedRequestEnvelope {
                    envelope,
                    should_materialize_forward,
                }))
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use bytes::Bytes;
    use http::header::HOST;
    use http_body_util::{Full, combinators::BoxBody};
    use impulse_config::config::{
        ForwardedHeaderPolicy, ForwardedHeaderPolicyMode, UpstreamHostPolicy,
        UpstreamHostPolicyMode,
    };
    use impulse_errors::{BridgeError, ProxyError};

    use super::*;
    use crate::runtime::connection::auth::PendingHeaderMutation;

    fn empty_body() -> BoxBody<Bytes, Infallible> {
        BoxBody::new(Full::new(Bytes::new()))
    }

    fn h2_endpoint() -> BackendEndpoint {
        BackendEndpoint::parse("backend.internal:443").expect("endpoint")
    }

    #[test]
    fn build_request_resolves_pass_through_rewrite_and_upstream_host_policies() {
        let endpoint = h2_endpoint();

        let pass_through = PendingForward::sample_for_test(vec![]);
        let pass_through_req = pass_through
            .build_request(&endpoint, empty_body(), Some(0))
            .expect("pass-through request");
        assert_eq!(
            pass_through_req
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok()),
            Some("api.example.com")
        );

        let rewrite = PendingForward {
            host_policy: UpstreamHostPolicy {
                mode: UpstreamHostPolicyMode::Rewrite,
                host: Some("origin.example.com".to_string()),
            },
            ..PendingForward::sample_for_test(vec![])
        };
        let rewrite_req = rewrite
            .build_request(&endpoint, empty_body(), Some(0))
            .expect("rewrite request");
        assert_eq!(
            rewrite_req
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok()),
            Some("origin.example.com")
        );
        assert_eq!(
            rewrite_req
                .headers()
                .get("x-forwarded-host")
                .and_then(|value| value.to_str().ok()),
            Some("origin.example.com")
        );

        let upstream = PendingForward {
            host_policy: UpstreamHostPolicy {
                mode: UpstreamHostPolicyMode::Upstream,
                host: None,
            },
            ..PendingForward::sample_for_test(vec![])
        };
        let upstream_req = upstream
            .build_request(&endpoint, empty_body(), Some(0))
            .expect("upstream-host request");
        assert_eq!(
            upstream_req
                .headers()
                .get(HOST)
                .and_then(|value| value.to_str().ok()),
            Some("backend.internal:443")
        );
    }

    #[test]
    fn build_request_applies_forwarded_header_policy_without_duplicate_drift() {
        let pending_forward = PendingForward {
            forwarded_header_policy: ForwardedHeaderPolicy {
                mode: ForwardedHeaderPolicyMode::Append,
            },
            ..PendingForward::sample_for_test(vec![
                quiche::h3::Header::new(
                    b"forwarded",
                    b"for=1.2.3.4;proto=http;host=\"old.example\"",
                ),
                quiche::h3::Header::new(b"x-forwarded-for", b"1.2.3.4"),
                quiche::h3::Header::new(b"x-forwarded-proto", b"http"),
                quiche::h3::Header::new(b"x-forwarded-host", b"old.example"),
                quiche::h3::Header::new(b"authorization", b"Bearer route-token"),
            ])
        };

        let request = pending_forward
            .build_request(&h2_endpoint(), empty_body(), Some(0))
            .expect("request");
        let headers = request.headers();

        assert_eq!(
            headers
                .get("forwarded")
                .and_then(|value| value.to_str().ok()),
            Some(
                "for=1.2.3.4;proto=http;host=\"old.example\", for=203.0.113.55;proto=https;host=\"api.example.com\""
            )
        );
        assert_eq!(
            headers
                .get("x-forwarded-for")
                .and_then(|value| value.to_str().ok()),
            Some("1.2.3.4, 203.0.113.55")
        );
        assert_eq!(
            headers
                .get("x-forwarded-proto")
                .and_then(|value| value.to_str().ok()),
            Some("http, https")
        );
        assert_eq!(
            headers
                .get("x-forwarded-host")
                .and_then(|value| value.to_str().ok()),
            Some("old.example, api.example.com")
        );
        assert_eq!(
            headers.keys().filter(|name| *name == "forwarded").count(),
            1,
            "forwarded policy should normalize to one forwarded header"
        );
        assert_eq!(
            headers
                .get("authorization")
                .and_then(|value| value.to_str().ok()),
            Some("Bearer route-token")
        );
    }

    #[test]
    fn build_request_injects_auth_mutations_after_configured_headers() {
        let pending_forward = PendingForward {
            auth_header_mutations: Some(smallvec::smallvec![
                PendingHeaderMutation::Upsert {
                    name: b"x-auth-user".to_vec(),
                    value: b"alice".to_vec(),
                },
                PendingHeaderMutation::Remove {
                    name: b"x-remove-me".to_vec(),
                },
            ]),
            ..PendingForward::sample_for_test(vec![
                quiche::h3::Header::new(b"x-configured-auth", b"route-policy"),
                quiche::h3::Header::new(b"x-auth-user", b"stale"),
                quiche::h3::Header::new(b"x-remove-me", b"1"),
            ])
        };

        let request = pending_forward
            .build_request(&h2_endpoint(), empty_body(), Some(0))
            .expect("request");
        let headers = request.headers();

        assert_eq!(
            headers
                .get("x-configured-auth")
                .and_then(|value| value.to_str().ok()),
            Some("route-policy")
        );
        assert_eq!(
            headers
                .get("x-auth-user")
                .and_then(|value| value.to_str().ok()),
            Some("alice")
        );
        assert!(!headers.contains_key("x-remove-me"));
    }

    #[test]
    fn request_headers_borrows_original_headers_when_no_auth_mutations_are_pending() {
        let pending_forward =
            PendingForward::sample_for_test(vec![quiche::h3::Header::new(b"x-test", b"1")]);

        assert!(matches!(
            pending_forward.request_headers_cow(),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn request_headers_materializes_owned_headers_when_auth_mutations_are_pending() {
        let pending_forward = PendingForward {
            auth_header_mutations: Some(smallvec::smallvec![PendingHeaderMutation::Upsert {
                name: b"x-auth-user".to_vec(),
                value: b"alice".to_vec(),
            }]),
            ..PendingForward::sample_for_test(vec![quiche::h3::Header::new(b"x-test", b"1")])
        };

        assert!(matches!(
            pending_forward.request_headers_cow(),
            Cow::Owned(_)
        ));
    }

    #[test]
    fn websocket_tunnel_headers_borrow_when_upgrade_headers_are_already_present() {
        let pending_forward = PendingForward::sample_for_test(vec![
            quiche::h3::Header::new(b"upgrade", b"websocket"),
            quiche::h3::Header::new(b"connection", b"upgrade"),
        ]);

        assert!(matches!(
            pending_forward.request_headers_for_http1_websocket_tunnel(),
            Cow::Borrowed(_)
        ));
    }

    #[test]
    fn websocket_tunnel_headers_materialize_owned_headers_when_upgrade_headers_are_missing() {
        let pending_forward =
            PendingForward::sample_for_test(vec![quiche::h3::Header::new(b"x-test", b"1")]);

        let headers = pending_forward.request_headers_for_http1_websocket_tunnel();
        assert!(matches!(headers, Cow::Owned(_)));
        assert!(
            headers
                .iter()
                .any(|header| header.name().eq_ignore_ascii_case(b"upgrade"))
        );
        assert!(
            headers
                .iter()
                .any(|header| header.name().eq_ignore_ascii_case(b"connection"))
        );
    }

    #[test]
    fn build_request_rejects_invalid_headers_before_upstream_dispatch() {
        let pending_forward =
            PendingForward::sample_for_test(vec![quiche::h3::Header::new(b"bad header", b"1")]);

        let err = pending_forward
            .build_request(&h2_endpoint(), empty_body(), Some(0))
            .expect_err("invalid header should fail request build");

        assert!(matches!(
            err,
            ProxyError::Bridge(BridgeError::InvalidHeader)
        ));
    }
}
