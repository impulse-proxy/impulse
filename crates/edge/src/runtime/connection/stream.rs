use std::{collections::VecDeque, sync::Arc, time::Instant};

use bytes::Bytes;
use http::StatusCode;
pub(crate) use impulse_contracts::{
    BackendFailureReason, CancellationReason, CompletionReason, RejectionReason, SpanId,
    TerminalReason, TimeoutReason, TraceId, TunnelMode,
};
use impulse_errors::ProxyError;
#[cfg(test)]
pub(crate) use impulse_http3_ingress::StreamAdmissionState;
pub(crate) use impulse_http3_ingress::{
    RequestBodyState, RequestMode, ResponseEmissionState, StreamPhase,
};
use impulse_policy::AdaptivePermit;
use tokio::{
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
    task::AbortHandle,
};
use tracing::Span;

#[cfg(feature = "quota")]
use crate::edge_core::request_execution::QuotaRejectedDecision;
use crate::{
    OverloadShedReason,
    edge_core::request_completion::RequestCompletion,
    resilience::route_queue::RouteQueuePermit,
    runtime::connection::{
        auth::{ExternalAuthFailureDisposition, ExternalAuthResult},
        direct_response::ResponseSource,
        request::PendingForward,
        response::{ResponseChunk, UpstreamResult},
    },
};

#[derive(Debug, Clone)]
pub(crate) struct RequestContext {
    pub(crate) request_id: impulse_contracts::RequestId,
    pub(crate) tracing: Option<RequestTracingState>,
    pub(crate) method: Arc<str>,
    pub(crate) path: Arc<str>,
    pub(crate) authority: Option<String>,
    pub(crate) start: Instant,
    pub(crate) total_request_deadline: Instant,
    pub(crate) completion: RequestCompletion,
}

#[derive(Debug, Clone)]
pub(crate) struct RequestTracingState {
    pub(crate) trace_id: Option<TraceId>,
    pub(crate) span_id: Option<SpanId>,
    pub(crate) span: Option<Span>,
}

#[derive(Debug, Clone)]
pub(crate) struct RoutingSnapshot {
    pub(crate) route_id: impulse_contracts::RouteId,
    pub(crate) upstream_id: impulse_contracts::UpstreamId,
    pub(crate) backend_id: impulse_contracts::BackendId,
    pub(crate) backend_addr: Arc<str>,
    pub(crate) backend_index: usize,
    pub(crate) upstream_name: Arc<str>,
    pub(crate) route_reason: crate::routing::decision::RouteDecisionReason,
    pub(crate) route_path_len: usize,
    pub(crate) route_host_specific: bool,
    pub(crate) backend_lb: Option<&'static str>,
}

pub(crate) struct RequestIntakeState {
    pub(crate) context: RequestContext,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
}

pub(crate) struct AwaitingAuthState {
    pub(crate) context: RequestContext,
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) pending_forward: Arc<PendingForward>,
    pub(crate) auth_result_rx: oneshot::Receiver<ExternalAuthResult>,
    pub(crate) auth_abort: AbortHandle,
    pub(crate) auth_started_at: Instant,
    pub(crate) auth_deadline: Instant,
    pub(crate) auth_disposition: ExternalAuthFailureDisposition,
}

impl AwaitingAuthState {
    pub(crate) fn poll_non_blocking(&mut self, now: Instant) -> Option<ExternalAuthResult> {
        if now >= self.auth_deadline {
            return Some(Err(ProxyError::Timeout));
        }

        match self.auth_result_rx.try_recv() {
            Ok(result) => Some(result),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(ProxyError::Transport(
                "external auth task dropped sender".into(),
            ))),
        }
    }
}

#[cfg(feature = "quota")]
pub(crate) struct AwaitingQuotaState {
    pub(crate) context: RequestContext,
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) pending_forward: Arc<PendingForward>,
    pub(crate) quota_result_rx: oneshot::Receiver<Option<QuotaRejectedDecision>>,
    pub(crate) quota_abort: AbortHandle,
    pub(crate) quota_started_at: Instant,
    pub(crate) quota_deadline: Instant,
}

#[cfg(feature = "quota")]
impl AwaitingQuotaState {
    pub(crate) fn poll_non_blocking(
        &mut self,
        now: Instant,
    ) -> Option<Result<Option<QuotaRejectedDecision>, ProxyError>> {
        if now >= self.quota_deadline {
            return Some(Err(ProxyError::Timeout));
        }

        match self.quota_result_rx.try_recv() {
            Ok(result) => Some(Ok(result)),
            Err(oneshot::error::TryRecvError::Empty) => None,
            Err(oneshot::error::TryRecvError::Closed) => Some(Err(ProxyError::Transport(
                "quota task dropped sender".into(),
            ))),
        }
    }
}

pub(crate) struct DispatchReadyState {
    pub(crate) context: RequestContext,
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) pending_forward: Arc<PendingForward>,
}

pub(crate) struct RequestBodyRuntime {
    pub(crate) body_buf: VecDeque<Bytes>,
    pub(crate) body_buf_bytes: usize,
    pub(crate) body_bytes_received: usize,
    pub(crate) last_body_activity: Instant,
    pub(crate) request_fin_received: bool,
}

impl RequestBodyRuntime {
    #[cfg(test)]
    pub(crate) fn empty(now: Instant) -> Self {
        Self {
            body_buf: VecDeque::new(),
            body_buf_bytes: 0,
            body_bytes_received: 0,
            last_body_activity: now,
            request_fin_received: false,
        }
    }
}

pub(crate) struct AdmissionPermits {
    pub(crate) _global: OwnedSemaphorePermit,
    pub(crate) _upstream: OwnedSemaphorePermit,
    pub(crate) _adaptive: AdaptivePermit,
    pub(crate) _route_queue: RouteQueuePermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct BackendAccountingState {
    pub(crate) response_status: Option<StatusCode>,
    pub(crate) finalized: bool,
}

impl BackendAccountingState {
    pub(crate) fn should_finalize(self) -> bool {
        !self.finalized
    }
}

pub(crate) struct BackendDispatchState {
    pub(crate) body_tx: Option<mpsc::Sender<Bytes>>,
    pub(crate) upstream_result_rx: oneshot::Receiver<UpstreamResult>,
    pub(crate) backend_accounting: BackendAccountingState,
}

pub(crate) struct AdmittedState {
    pub(crate) context: RequestContext,
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) pending_forward: Arc<PendingForward>,
    pub(crate) permits: AdmissionPermits,
}

pub(crate) struct AwaitingUpstreamState {
    pub(crate) _context: RequestContext,
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body: RequestBodyState,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) pending_forward: Arc<PendingForward>,
    pub(crate) permits: AdmissionPermits,
    pub(crate) dispatch: BackendDispatchState,
}

pub(crate) struct ResponseStreamingState {
    pub(crate) routing: RoutingSnapshot,
    pub(crate) request_mode: RequestMode,
    pub(crate) request_body_runtime: Option<RequestBodyRuntime>,
    pub(crate) _permits: AdmissionPermits,
    pub(crate) emission: ResponseEmissionState,
    pub(crate) response_source: ResponseSource,
    pub(crate) pending_chunks: VecDeque<ResponseChunk>,
    pub(crate) response_body_pump_abort: Option<AbortHandle>,
    pub(crate) backend_accounting: BackendAccountingState,
}

#[derive(Debug, Clone)]
pub(crate) struct TerminalSnapshot {
    pub(crate) context: RequestContext,
    pub(crate) routing: Option<RoutingSnapshot>,
    pub(crate) request_mode: RequestMode,
    pub(crate) response_status: Option<StatusCode>,
    pub(crate) overload_reason: Option<OverloadShedReason>,
    pub(crate) backend_accounting: Option<BackendAccountingState>,
}

pub(crate) struct CompletedState {
    pub(crate) _reason: CompletionReason,
    pub(crate) snapshot: TerminalSnapshot,
}

pub(crate) struct CancelledState {
    pub(crate) _reason: CancellationReason,
    pub(crate) snapshot: TerminalSnapshot,
}

pub(crate) struct TimedOutState {
    pub(crate) reason: TimeoutReason,
    pub(crate) snapshot: TerminalSnapshot,
}

pub(crate) struct RejectedState {
    pub(crate) reason: RejectionReason,
    pub(crate) snapshot: TerminalSnapshot,
}

pub(crate) struct BackendFailedState {
    pub(crate) reason: BackendFailureReason,
    pub(crate) snapshot: TerminalSnapshot,
}

pub(crate) enum TerminalState {
    Completed(CompletedState),
    Cancelled(CancelledState),
    TimedOut(TimedOutState),
    Rejected(RejectedState),
    BackendFailed(BackendFailedState),
}

impl TerminalState {
    pub(crate) fn from_reason(reason: TerminalReason, snapshot: TerminalSnapshot) -> Self {
        match reason {
            TerminalReason::Completed(reason) => Self::Completed(CompletedState {
                _reason: reason,
                snapshot,
            }),
            TerminalReason::Cancelled(reason) => Self::Cancelled(CancelledState {
                _reason: reason,
                snapshot,
            }),
            TerminalReason::TimedOut(reason) => Self::TimedOut(TimedOutState { reason, snapshot }),
            TerminalReason::Rejected(reason) => Self::Rejected(RejectedState { reason, snapshot }),
            TerminalReason::BackendFailed(reason) => {
                Self::BackendFailed(BackendFailedState { reason, snapshot })
            }
        }
    }

    pub(crate) fn should_finalize_backend_accounting(&self) -> bool {
        match self {
            Self::Completed(state) => state
                .snapshot
                .backend_accounting
                .is_some_and(BackendAccountingState::should_finalize),
            Self::Cancelled(state) => state
                .snapshot
                .backend_accounting
                .is_some_and(BackendAccountingState::should_finalize),
            Self::TimedOut(state) => state
                .snapshot
                .backend_accounting
                .is_some_and(BackendAccountingState::should_finalize),
            Self::Rejected(state) => state
                .snapshot
                .backend_accounting
                .is_some_and(BackendAccountingState::should_finalize),
            Self::BackendFailed(state) => state
                .snapshot
                .backend_accounting
                .is_some_and(BackendAccountingState::should_finalize),
        }
    }
}

pub(crate) enum RequestExecutionState {
    AwaitingAuth(AwaitingAuthState),
    #[cfg(feature = "quota")]
    AwaitingQuota(AwaitingQuotaState),
    DispatchReady(DispatchReadyState),
    Admitted(AdmittedState),
    AwaitingUpstream(AwaitingUpstreamState),
    StreamingResponse(ResponseStreamingState),
    Terminal(TerminalState),
}

impl RequestExecutionState {
    pub(crate) fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }

    pub(crate) fn should_finalize_backend_accounting(&self) -> bool {
        match self {
            Self::AwaitingUpstream(state) => state.dispatch.backend_accounting.should_finalize(),
            Self::StreamingResponse(state) => state.backend_accounting.should_finalize(),
            Self::Terminal(state) => state.should_finalize_backend_accounting(),
            Self::AwaitingAuth(_) | Self::DispatchReady(_) | Self::Admitted(_) => false,
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => false,
        }
    }

    pub(crate) fn can_accept_request_body(&self) -> bool {
        match self {
            Self::AwaitingAuth(state) => state.request_body.can_accept_downstream_body(),
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(state) => state.request_body.can_accept_downstream_body(),
            Self::DispatchReady(state) => state.request_body.can_accept_downstream_body(),
            Self::Admitted(state) => state.request_body.can_accept_downstream_body(),
            Self::AwaitingUpstream(state) => state.request_body.can_accept_downstream_body(),
            Self::StreamingResponse(_) | Self::Terminal(_) => false,
        }
    }

    pub(crate) fn can_poll_upstream(&self) -> bool {
        match self {
            Self::AwaitingUpstream(state) => {
                state.request_mode.is_tunnel() || state.request_body.forwarding_complete()
            }
            _ => false,
        }
    }

    pub(crate) fn phase(&self) -> StreamPhase {
        match self {
            Self::AwaitingAuth(_) | Self::DispatchReady(_) | Self::Admitted(_) => {
                StreamPhase::ReceivingRequest
            }
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => StreamPhase::ReceivingRequest,
            Self::AwaitingUpstream(_) => StreamPhase::AwaitingUpstream,
            Self::StreamingResponse(_) => StreamPhase::SendingResponse,
            Self::Terminal(TerminalState::Completed(_)) => StreamPhase::Completed,
            Self::Terminal(_) => StreamPhase::Terminal,
        }
    }

    #[cfg(test)]
    pub(crate) fn admission_state(&self) -> StreamAdmissionState {
        match self {
            Self::AwaitingAuth(_) => StreamAdmissionState::WaitingForAuth,
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => StreamAdmissionState::WaitingForQuota,
            Self::DispatchReady(_)
            | Self::Admitted(_)
            | Self::AwaitingUpstream(_)
            | Self::StreamingResponse(_) => StreamAdmissionState::ReadyToForward,
            Self::Terminal(TerminalState::Rejected(_)) => StreamAdmissionState::Denied,
            Self::Terminal(_) => StreamAdmissionState::ReadyToForward,
        }
    }
}
