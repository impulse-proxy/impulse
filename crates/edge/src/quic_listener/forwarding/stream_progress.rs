use super::{orchestration_service::ForwardingOrchestrationService, *};
use crate::{
    edge_core::body_guardrails::{
        BodyLimitKind, BodyTimeoutKind, RequestBodyGuardrailConfig, RequestBodyGuardrailDecision,
        RequestBodyGuardrailInput, checked_request_body_ingress, evaluate_request_body_timeouts,
    },
    runtime::connection::{
        response::ForwardingPolicyTelemetry,
        stream::{CompletionReason, RequestBodyState, TimeoutReason},
    },
};

impl Http3Service {
    pub(in crate::quic_listener) fn push_request_chunk(
        req: &mut RequestEnvelope,
        chunk: Bytes,
        metrics: &Metrics,
        max_request_body_bytes: usize,
        request_buffer_global_cap_bytes: usize,
    ) -> Result<(), RequestBufferError> {
        let chunk_len = chunk.len();
        if !metrics
            .request_observations()
            .try_reserve_request_buffer(chunk_len, request_buffer_global_cap_bytes)
        {
            return Err(RequestBufferError::Global);
        }

        let next_state = checked_request_body_ingress(
            RequestBodyGuardrailConfig {
                idle_timeout: Duration::ZERO,
                total_timeout: Duration::ZERO,
                max_body_bytes: max_request_body_bytes,
                max_buffered_bytes: max_request_body_bytes,
            },
            RequestBodyGuardrailInput {
                elapsed: Duration::ZERO,
                idle_for: Duration::ZERO,
                // The ingress path already advanced total bytes_received for this
                // downstream read before chunk buffering begins. Subtract the
                // current chunk here so total-body cap validation is not applied
                // twice when backpressure forces buffering.
                bytes_received: req.body_bytes_received().saturating_sub(chunk_len),
                buffered_bytes: req.body_buf_bytes(),
                next_chunk_bytes: chunk_len,
                declared_content_length: None,
                exempt_from_body_size_cap: false,
            },
        );
        let Ok(next_state) = next_state else {
            metrics
                .request_observations()
                .release_request_buffer(chunk_len);
            return Err(match next_state {
                Err(RequestBodyGuardrailDecision::Reject {
                    kind: BodyLimitKind::BodySize,
                }) => RequestBufferError::BodySize,
                Err(RequestBodyGuardrailDecision::Reject { .. }) => RequestBufferError::Stream,
                Err(other) => unreachable!(
                    "request ingress should not timeout in enqueue path: {:?}",
                    other
                ),
                Ok(_) => unreachable!("handled Ok state before request buffer error mapping"),
            });
        };
        let Some(body_buf) = req.body_buf_mut() else {
            // No body runtime exists (bodyless, intake or terminal request), so
            // there is nowhere to hold the chunk.
            metrics
                .request_observations()
                .release_request_buffer(chunk_len);
            return Err(RequestBufferError::Stream);
        };
        body_buf.push_back(chunk);
        req.set_body_buf_bytes(next_state.buffered_bytes);
        req.transition_request_body_buffered();
        Ok(())
    }

    pub(in crate::quic_listener) fn enqueue_request_chunk(
        req: &mut RequestEnvelope,
        chunk: Bytes,
        metrics: &Metrics,
        max_request_body_bytes: usize,
        request_buffer_global_cap_bytes: usize,
    ) -> Result<(), RequestBufferError> {
        if !req.can_accept_request_body() {
            return Ok(());
        }

        if let Some(tx) = req.body_tx().cloned() {
            match tx.try_send(chunk) {
                Ok(()) => Ok(()),
                Err(TrySendError::Full(chunk)) => Self::push_request_chunk(
                    req,
                    chunk,
                    metrics,
                    max_request_body_bytes,
                    request_buffer_global_cap_bytes,
                ),
                Err(TrySendError::Closed(_chunk)) => {
                    if req.body_buf_bytes() > 0 {
                        metrics
                            .request_observations()
                            .release_request_buffer(req.body_buf_bytes());
                    }
                    if let Some(body_buf) = req.body_buf_mut() {
                        body_buf.clear();
                    }
                    req.set_body_buf_bytes(0);
                    req.transition_request_body_forward_closed(metrics);
                    Ok(())
                }
            }
        } else {
            Self::push_request_chunk(
                req,
                chunk,
                metrics,
                max_request_body_bytes,
                request_buffer_global_cap_bytes,
            )
        }
    }

    pub(in crate::quic_listener) fn flush_request_buffer(
        req: &mut RequestEnvelope,
        metrics: &Metrics,
    ) -> RequestBodyState {
        let Some(tx) = req.body_tx().cloned() else {
            return req.refresh_request_body_state();
        };

        loop {
            let Some(chunk) = req.body_buf_mut().and_then(|body_buf| body_buf.pop_front()) else {
                break;
            };
            let len = chunk.len();
            match tx.try_send(chunk) {
                Ok(()) => {
                    req.set_body_buf_bytes(req.body_buf_bytes().saturating_sub(len));
                    metrics.request_observations().release_request_buffer(len);
                }
                Err(TrySendError::Full(chunk)) => {
                    if let Some(body_buf) = req.body_buf_mut() {
                        body_buf.push_front(chunk);
                    }
                    break;
                }
                Err(TrySendError::Closed(_chunk)) => {
                    if req.body_buf_bytes() > 0 {
                        metrics
                            .request_observations()
                            .release_request_buffer(req.body_buf_bytes());
                    }
                    if let Some(body_buf) = req.body_buf_mut() {
                        body_buf.clear();
                    }
                    req.set_body_buf_bytes(0);
                    req.transition_request_body_forward_closed(metrics);
                    break;
                }
            }
        }

        if req.should_close_request_body_forwarding() {
            return req.transition_request_body_forward_closed(metrics);
        }

        let next = req.refresh_request_body_state();
        if matches!(next, RequestBodyState::FinReceived) && req.body_tx().is_some() {
            // A finished request can drain its last buffered chunk in this call.
            // Close the upstream body sender immediately so the backend sees EOF
            // without waiting for another progress pass that may never re-enter
            // the request-body branch.
            return req.transition_request_body_forward_closed(metrics);
        }

        next
    }

    /// Advance all in-flight streams without blocking.
    ///
    /// Called after every packet-driven `handle_h3` pass and from
    /// `handle_timeouts` so progress continues even when no new client
    /// packets arrive.
    ///
    /// Per stream, in order:
    /// 1. Drain request body buffer -> body channel (`try_send`).
    /// 2. Close body channel once FIN received and buffer empty.
    /// 3. Poll `upstream_result_rx` (`try_recv`).
    ///    - Error result  -> send error response, mark terminal.
    ///    - Ok result     -> send H3 response headers, spawn body-pump task,
    ///      store `response_chunk_rx`, transition to SendingResponse.
    /// 4. Flush `response_chunk_rx` chunks into H3 (`try_recv` loop).
    ///    - `Data`     -> HTTP/3 response adapter body write
    ///    - `Trailers` -> HTTP/3 response adapter trailer write
    ///    - `End`      -> HTTP/3 response adapter final write, mark Completed
    ///    - `Error`    -> send 502, mark Failed
    /// 5. Remove streams in terminal phase (Completed / Failed).
    pub(in crate::quic_listener) fn advance_streams_non_blocking(
        streams: &mut impulse_http3_ingress::ActiveStreams<RequestEnvelope>,
        stream_id_scratch: &mut Vec<u64>,
        quic: &mut quiche::Connection,
        h3: &mut quiche::h3::Connection,
        exec_ctx: &ForwardingExecutionCtx<'_>,
        shared_ctx: &ForwardingSharedCtx<'_>,
        progress_config: &StreamProgressConfig,
    ) -> Result<(), quiche::h3::Error> {
        let metrics = shared_ctx.metrics.as_ref();
        let resilience = shared_ctx.resilience;
        streams.copy_stream_ids_into(stream_id_scratch);

        for stream_id in stream_id_scratch.iter().copied() {
            let now = Instant::now();
            if let Some(req) = streams.get(&stream_id)
                && req.can_accept_request_body()
            {
                let timeout_decision = evaluate_request_body_timeouts(
                    RequestBodyGuardrailConfig {
                        idle_timeout: progress_config.client_body_idle_timeout,
                        total_timeout: req
                            .total_request_deadline
                            .checked_duration_since(req.start)
                            .unwrap_or_default(),
                        max_body_bytes: usize::MAX,
                        max_buffered_bytes: usize::MAX,
                    },
                    RequestBodyGuardrailInput {
                        elapsed: req.start.elapsed(),
                        idle_for: now.saturating_duration_since(req.last_body_activity()),
                        bytes_received: req.body_bytes_received(),
                        buffered_bytes: req.body_buf_bytes(),
                        next_chunk_bytes: 0,
                        declared_content_length: None,
                        exempt_from_body_size_cap: false,
                    },
                );

                if matches!(
                    timeout_decision,
                    RequestBodyGuardrailDecision::Timeout {
                        kind: BodyTimeoutKind::Total,
                    }
                ) {
                    if let Err(protocol_err) = Self::handle_forward_result(
                        h3,
                        quic,
                        stream_id,
                        req,
                        Err(ProxyError::Timeout),
                        shared_ctx,
                    ) {
                        error!(
                            "failed to emit timeout response for stream {}: {:?}",
                            stream_id, protocol_err
                        );
                    }
                    resilience
                        .adaptive_admission
                        .observe(req.start.elapsed(), true);
                    if let Some(req) = streams.get_mut(&stream_id) {
                        req.transition_to_terminal_with_cleanup(
                            TerminalReason::TimedOut(TimeoutReason::RequestBodyTotal),
                            metrics,
                        );
                    }
                    streams.remove(&stream_id);
                    continue;
                }

                if matches!(
                    timeout_decision,
                    RequestBodyGuardrailDecision::Timeout {
                        kind: BodyTimeoutKind::Idle,
                    }
                ) {
                    metrics.request_observations().inc_timeout();
                    let _ = req.complete_with(|| {
                        crate::runtime::connection::outcome::observe_proxy_error_outcome(
                            metrics,
                            crate::runtime::connection::outcome::RouteOutcomeTarget {
                                route: req.upstream_name.as_deref().unwrap_or("unrouted"),
                            },
                            Some(crate::runtime::connection::outcome::BackendOutcomeTarget {
                                upstream: req.upstream_name.as_deref().unwrap_or("unrouted"),
                                backend_addr: req.backend_addr.as_deref(),
                                backend_index: req.backend_index,
                            }),
                            req.start.elapsed(),
                            Some(http::StatusCode::REQUEST_TIMEOUT),
                            &ProxyError::Timeout,
                            None,
                        )
                    });
                    let _ = Self::send_simple_response(
                        h3,
                        quic,
                        stream_id,
                        http::StatusCode::REQUEST_TIMEOUT,
                        b"request body idle timeout\n",
                    );
                    resilience
                        .adaptive_admission
                        .observe(req.start.elapsed(), true);
                    if let Some(req) = streams.get_mut(&stream_id) {
                        req.transition_to_terminal_with_cleanup(
                            TerminalReason::TimedOut(TimeoutReason::RequestBodyIdle),
                            metrics,
                        );
                    }
                    streams.remove(&stream_id);
                    continue;
                }
            }

            if let Some(req) = streams.get(&stream_id)
                && now >= req.total_request_deadline
            {
                if let Err(protocol_err) = Self::handle_forward_result(
                    h3,
                    quic,
                    stream_id,
                    req,
                    Err(ProxyError::Timeout),
                    shared_ctx,
                ) {
                    error!(
                        "failed to emit timeout response for stream {}: {:?}",
                        stream_id, protocol_err
                    );
                }
                resilience
                    .adaptive_admission
                    .observe(req.start.elapsed(), true);
                if let Some(req) = streams.get_mut(&stream_id) {
                    let reason = TerminalReason::TimedOut(req.total_request_timeout_reason());
                    req.transition_to_terminal_with_cleanup(reason, metrics);
                }
                streams.remove(&stream_id);
                continue;
            }

            if let Some(req) = streams.get_mut(&stream_id) {
                let _ = Self::flush_request_buffer(req, metrics);
            }

            let auth_ready = streams
                .get_mut(&stream_id)
                .and_then(|req| req.poll_awaiting_auth_and_resume(now));

            if let Some(auth_result) = auth_ready {
                let keep_stream = if let Some(req) = streams.get_mut(&stream_id) {
                    Self::complete_auth_result(
                        stream_id,
                        req,
                        auth_result,
                        h3,
                        quic,
                        exec_ctx,
                        shared_ctx,
                    )?
                } else {
                    false
                };
                if !keep_stream {
                    streams.remove(&stream_id);
                    continue;
                }
            }

            #[cfg(feature = "quota")]
            let quota_ready = streams
                .get_mut(&stream_id)
                .and_then(|req| req.poll_awaiting_quota_and_resume(now));

            #[cfg(feature = "quota")]
            if let Some(quota_result) = quota_ready {
                let keep_stream = if let Some(req) = streams.get_mut(&stream_id) {
                    Self::materialize_forward_after_quota(
                        stream_id,
                        req,
                        h3,
                        quic,
                        exec_ctx,
                        shared_ctx,
                        Some(quota_result),
                    )?
                } else {
                    false
                };
                if !keep_stream {
                    streams.remove(&stream_id);
                    continue;
                }
            }

            let can_poll_upstream = streams
                .get(&stream_id)
                .is_some_and(can_poll_upstream_result);
            let upstream_ready: Option<UpstreamResult> = if can_poll_upstream {
                streams
                    .get_mut(&stream_id)
                    .and_then(RequestEnvelope::upstream_result_rx_mut)
                    .and_then(|rx| match rx.try_recv() {
                        Ok(result) => Some(result),
                        Err(oneshot::error::TryRecvError::Empty) => None,
                        Err(oneshot::error::TryRecvError::Closed) => Some(UpstreamResult {
                            forward: Err(ProxyError::Transport(
                                "upstream task dropped sender".into(),
                            )),
                            policy: ForwardingPolicyTelemetry::default(),
                        }),
                    })
            } else {
                None
            };

            if let Some(forward_result) = upstream_ready {
                ForwardingOrchestrationService::record_policy_metrics(
                    metrics,
                    &forward_result.policy,
                );

                if let Some(req) = streams.get_mut(&stream_id) {
                    req.retry_count = forward_result.policy.retry.count;
                    req.error_kind = match &forward_result.forward {
                        Err(ProxyError::Timeout) => Some("timeout"),
                        Err(ProxyError::Tls(_)) => Some("tls"),
                        Err(ProxyError::Transport(_) | ProxyError::RequestTransport(_)) => {
                            Some("transport")
                        }
                        Err(ProxyError::Pool(_)) => Some("pool"),
                        Err(ProxyError::Protocol(_) | ProxyError::RequestProtocol(_)) => {
                            Some("protocol")
                        }
                        Err(ProxyError::Bridge(_)) => Some("bridge"),
                        Ok(_) => None,
                    };
                }
                match forward_result.forward {
                    Ok(success) => {
                        let decision = if let Some(req) = streams.get(&stream_id) {
                            Self::prepare_response_start_decision(
                                req,
                                success,
                                progress_config,
                                metrics,
                            )
                        } else {
                            continue;
                        };
                        let immediate_terminal = if let Some(req) = streams.get_mut(&stream_id) {
                            match Self::apply_response_start_decision(
                                stream_id, req, decision, quic, h3, shared_ctx,
                            ) {
                                Ok(immediate_terminal) => immediate_terminal,
                                Err(err) => {
                                    if let Err(protocol_err) = Self::handle_forward_result(
                                        h3,
                                        quic,
                                        stream_id,
                                        req,
                                        Err(err),
                                        shared_ctx,
                                    ) {
                                        error!(
                                            "failed to emit recoverable response-start error on stream {}: {:?}",
                                            stream_id, protocol_err
                                        );
                                    }
                                    resilience
                                        .adaptive_admission
                                        .observe(req.start.elapsed(), true);
                                    true
                                }
                            }
                        } else {
                            false
                        };
                        if immediate_terminal {
                            if let Some(req) = streams.get_mut(&stream_id)
                                && !req.execution.is_terminal()
                            {
                                req.transition_to_terminal_with_cleanup(
                                    TerminalReason::Completed(CompletionReason::ImmediateResponse),
                                    metrics,
                                );
                            }
                            streams.remove(&stream_id);
                            continue;
                        }
                    }
                    Err(err) => {
                        let terminal_reason = match &err {
                            ProxyError::Timeout => streams.get(&stream_id).map_or(
                                TerminalReason::TimedOut(TimeoutReason::AwaitingUpstream),
                                |req| TerminalReason::TimedOut(req.upstream_timeout_reason()),
                            ),
                            other => TerminalReason::BackendFailed(
                                backend_failure_reason_for_proxy_error(other),
                            ),
                        };
                        if let Some(req) = streams.get(&stream_id) {
                            if let Err(protocol_err) = Self::handle_forward_result(
                                h3,
                                quic,
                                stream_id,
                                req,
                                Err(err),
                                shared_ctx,
                            ) {
                                error!(
                                    "failed to emit recoverable forward error response on stream {}: {:?}",
                                    stream_id, protocol_err
                                );
                            }
                            resilience
                                .adaptive_admission
                                .observe(req.start.elapsed(), true);
                        }
                        if let Some(req) = streams.get_mut(&stream_id) {
                            req.transition_to_terminal_with_cleanup(terminal_reason, metrics);
                        }
                        streams.remove(&stream_id);
                        continue;
                    }
                }
            }

            let terminal = if let Some(req) = streams.get_mut(&stream_id) {
                Self::flush_response_chunks(stream_id, req, quic, h3, shared_ctx)
            } else {
                false
            };

            if terminal {
                if let Some(req) = streams.get_mut(&stream_id)
                    && !req.execution.is_terminal()
                {
                    req.transition_to_terminal_with_cleanup(
                        TerminalReason::Cancelled(CancellationReason::OperatorAbort),
                        metrics,
                    );
                }
                streams.remove(&stream_id);
            }
        }

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use impulse_http3_ingress::ActiveStreams;

    #[derive(Clone, Copy, Debug, PartialEq, Eq)]
    enum StreamOutcome {
        Complete,
        Fail,
        Keep,
    }

    #[test]
    fn snapshot_pass_removes_completed_and_failed_streams_together() {
        let mut streams = ActiveStreams::new();
        streams.insert(1, StreamOutcome::Complete);
        streams.insert(2, StreamOutcome::Fail);
        streams.insert(3, StreamOutcome::Keep);
        let mut stream_id_scratch = Vec::with_capacity(3);

        streams.copy_stream_ids_into(&mut stream_id_scratch);
        let snapshot_capacity = stream_id_scratch.capacity();
        for index in 0..stream_id_scratch.len() {
            let stream_id = stream_id_scratch[index];
            if matches!(
                streams.get(&stream_id),
                Some(StreamOutcome::Complete | StreamOutcome::Fail)
            ) {
                streams.remove(&stream_id);
            }
        }

        assert_eq!(streams.len(), 1);
        assert_eq!(streams.get(&3), Some(&StreamOutcome::Keep));
        assert_eq!(stream_id_scratch.capacity(), snapshot_capacity);
    }

    #[test]
    fn stream_added_during_snapshot_waits_until_the_next_pass() {
        let mut streams = ActiveStreams::new();
        streams.insert(1, ());
        let mut stream_id_scratch = Vec::with_capacity(1);

        streams.copy_stream_ids_into(&mut stream_id_scratch);
        let mut visited = Vec::new();
        for index in 0..stream_id_scratch.len() {
            let stream_id = stream_id_scratch[index];
            visited.push(stream_id);
            if stream_id == 1 {
                streams.insert(2, ());
            }
        }

        assert_eq!(visited, [1]);
        streams.copy_stream_ids_into(&mut stream_id_scratch);
        assert_eq!(stream_id_scratch.len(), 2);
        assert!(stream_id_scratch.contains(&2));
    }
}
