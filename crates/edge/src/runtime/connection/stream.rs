use std::{collections::VecDeque, sync::Arc, time::Instant};

use bytes::Bytes;
use http::StatusCode;
pub(crate) use impulse_contracts::{
    BackendFailureReason, CancellationReason, CompletionReason, RejectionReason, SpanId,
    TerminalReason, TimeoutReason, TraceId, TunnelMode,
};
use impulse_errors::ProxyError;
pub(crate) use impulse_http3_ingress::{
    RequestBodyState, RequestMode, ResponseEmissionState, StreamAdmissionState, StreamPhase,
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
pub struct RequestContext {
    pub request_id: impulse_contracts::RequestId,
    pub tracing: Option<RequestTracingState>,
    pub method: String,
    pub path: String,
    pub authority: Option<String>,
    pub start: Instant,
    pub total_request_deadline: Instant,
    pub(crate) completion: RequestCompletion,
}

#[derive(Debug, Clone)]
pub struct RequestTracingState {
    pub trace_id: Option<TraceId>,
    pub span_id: Option<SpanId>,
    pub span: Option<Span>,
}

#[derive(Debug, Clone)]
pub struct RoutingSnapshot {
    pub route_id: impulse_contracts::RouteId,
    pub upstream_id: impulse_contracts::UpstreamId,
    pub backend_id: impulse_contracts::BackendId,
    pub backend_addr: String,
    pub backend_index: usize,
    pub upstream_name: Arc<str>,
    pub route_reason: crate::routing::decision::RouteDecisionReason,
    pub route_path_len: usize,
    pub route_host_specific: bool,
    pub backend_lb: Option<String>,
}

pub struct RequestIntakeState {
    pub context: RequestContext,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
}

pub struct AwaitingAuthState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub pending_forward: Arc<PendingForward>,
    pub(crate) auth_result_rx: oneshot::Receiver<ExternalAuthResult>,
    pub auth_abort: AbortHandle,
    pub auth_started_at: Instant,
    pub auth_deadline: Instant,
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
pub struct AwaitingQuotaState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub owner_worker_slot: usize,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub pending_forward: Arc<PendingForward>,
    pub(crate) quota_result_rx: oneshot::Receiver<Option<QuotaRejectedDecision>>,
    pub quota_abort: AbortHandle,
    pub quota_started_at: Instant,
    pub quota_deadline: Instant,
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

pub struct DispatchReadyState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub pending_forward: Arc<PendingForward>,
}

pub struct RequestBodyRuntime {
    pub body_buf: VecDeque<Bytes>,
    pub body_buf_bytes: usize,
    pub body_bytes_received: usize,
    pub last_body_activity: Instant,
    pub request_fin_received: bool,
}

impl RequestBodyRuntime {
    pub fn empty(now: Instant) -> Self {
        Self {
            body_buf: VecDeque::new(),
            body_buf_bytes: 0,
            body_bytes_received: 0,
            last_body_activity: now,
            request_fin_received: false,
        }
    }
}

pub struct AdmissionPermits {
    pub global: OwnedSemaphorePermit,
    pub upstream: OwnedSemaphorePermit,
    pub adaptive: AdaptivePermit,
    pub route_queue: RouteQueuePermit,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BackendAccountingState {
    pub response_status: Option<StatusCode>,
    pub finalized: bool,
}

impl BackendAccountingState {
    pub fn should_finalize(self) -> bool {
        !self.finalized
    }
}

pub struct BackendDispatchState {
    pub body_tx: Option<mpsc::Sender<Bytes>>,
    pub(crate) upstream_result_rx: oneshot::Receiver<UpstreamResult>,
    pub backend_accounting: BackendAccountingState,
}

pub struct AdmittedState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub pending_forward: Arc<PendingForward>,
    pub permits: AdmissionPermits,
}

pub struct AwaitingUpstreamState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub request_mode: RequestMode,
    pub request_body: RequestBodyState,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub pending_forward: Arc<PendingForward>,
    pub permits: AdmissionPermits,
    pub dispatch: BackendDispatchState,
}

pub struct ResponseStreamingState {
    pub context: RequestContext,
    pub routing: RoutingSnapshot,
    pub request_mode: RequestMode,
    pub request_body_runtime: Option<RequestBodyRuntime>,
    pub permits: AdmissionPermits,
    pub final_status: StatusCode,
    pub emission: ResponseEmissionState,
    pub(crate) response_source: ResponseSource,
    pub(crate) pending_chunks: VecDeque<ResponseChunk>,
    pub(crate) response_body_pump_abort: Option<AbortHandle>,
    pub backend_accounting: BackendAccountingState,
}

#[derive(Debug, Clone)]
pub struct TerminalSnapshot {
    pub context: RequestContext,
    pub routing: Option<RoutingSnapshot>,
    pub request_mode: RequestMode,
    pub response_status: Option<StatusCode>,
    pub overload_reason: Option<OverloadShedReason>,
    pub backend_accounting: Option<BackendAccountingState>,
}

pub struct CompletedState {
    pub reason: CompletionReason,
    pub snapshot: TerminalSnapshot,
}

pub struct CancelledState {
    pub reason: CancellationReason,
    pub snapshot: TerminalSnapshot,
}

pub struct TimedOutState {
    pub reason: TimeoutReason,
    pub snapshot: TerminalSnapshot,
}

pub struct RejectedState {
    pub reason: RejectionReason,
    pub snapshot: TerminalSnapshot,
}

pub struct BackendFailedState {
    pub reason: BackendFailureReason,
    pub snapshot: TerminalSnapshot,
}

pub enum TerminalState {
    Completed(CompletedState),
    Cancelled(CancelledState),
    TimedOut(TimedOutState),
    Rejected(RejectedState),
    BackendFailed(BackendFailedState),
}

impl TerminalState {
    pub(crate) fn from_reason(reason: TerminalReason, snapshot: TerminalSnapshot) -> Self {
        match reason {
            TerminalReason::Completed(reason) => {
                Self::Completed(CompletedState { reason, snapshot })
            }
            TerminalReason::Cancelled(reason) => {
                Self::Cancelled(CancelledState { reason, snapshot })
            }
            TerminalReason::TimedOut(reason) => Self::TimedOut(TimedOutState { reason, snapshot }),
            TerminalReason::Rejected(reason) => Self::Rejected(RejectedState { reason, snapshot }),
            TerminalReason::BackendFailed(reason) => {
                Self::BackendFailed(BackendFailedState { reason, snapshot })
            }
        }
    }

    pub fn terminal_status(&self) -> Option<StatusCode> {
        match self {
            Self::Completed(state) => state.snapshot.response_status,
            Self::Cancelled(state) => state.snapshot.response_status,
            Self::TimedOut(state) => state.snapshot.response_status,
            Self::Rejected(state) => state.snapshot.response_status,
            Self::BackendFailed(state) => state.snapshot.response_status,
        }
    }

    pub fn should_finalize_backend_accounting(&self) -> bool {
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

pub enum RequestExecutionState {
    Intake(RequestIntakeState),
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
    pub fn is_terminal(&self) -> bool {
        matches!(self, Self::Terminal(_))
    }

    pub fn terminal_status(&self) -> Option<StatusCode> {
        match self {
            Self::Terminal(state) => state.terminal_status(),
            _ => None,
        }
    }

    pub fn should_finalize_backend_accounting(&self) -> bool {
        match self {
            Self::AwaitingUpstream(state) => state.dispatch.backend_accounting.should_finalize(),
            Self::StreamingResponse(state) => state.backend_accounting.should_finalize(),
            Self::Terminal(state) => state.should_finalize_backend_accounting(),
            Self::Intake(_)
            | Self::AwaitingAuth(_)
            | Self::DispatchReady(_)
            | Self::Admitted(_) => false,
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => false,
        }
    }

    pub fn can_accept_request_body(&self) -> bool {
        match self {
            Self::Intake(state) => state.request_body.can_accept_downstream_body(),
            Self::AwaitingAuth(state) => state.request_body.can_accept_downstream_body(),
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(state) => state.request_body.can_accept_downstream_body(),
            Self::DispatchReady(state) => state.request_body.can_accept_downstream_body(),
            Self::Admitted(state) => state.request_body.can_accept_downstream_body(),
            Self::AwaitingUpstream(state) => state.request_body.can_accept_downstream_body(),
            Self::StreamingResponse(_) | Self::Terminal(_) => false,
        }
    }

    pub fn can_poll_upstream(&self) -> bool {
        match self {
            Self::AwaitingUpstream(state) => {
                state.request_mode.is_tunnel() || state.request_body.forwarding_complete()
            }
            _ => false,
        }
    }

    pub fn can_emit_response(&self) -> bool {
        matches!(self, Self::StreamingResponse(_))
    }

    pub fn phase(&self) -> StreamPhase {
        match self {
            Self::Intake(_)
            | Self::AwaitingAuth(_)
            | Self::DispatchReady(_)
            | Self::Admitted(_) => StreamPhase::ReceivingRequest,
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => StreamPhase::ReceivingRequest,
            Self::AwaitingUpstream(_) => StreamPhase::AwaitingUpstream,
            Self::StreamingResponse(_) => StreamPhase::SendingResponse,
            Self::Terminal(TerminalState::Completed(_)) => StreamPhase::Completed,
            Self::Terminal(_) => StreamPhase::Terminal,
        }
    }

    pub fn admission_state(&self) -> StreamAdmissionState {
        match self {
            Self::AwaitingAuth(_) => StreamAdmissionState::WaitingForAuth,
            #[cfg(feature = "quota")]
            Self::AwaitingQuota(_) => StreamAdmissionState::WaitingForQuota,
            Self::DispatchReady(_)
            | Self::Admitted(_)
            | Self::AwaitingUpstream(_)
            | Self::StreamingResponse(_) => StreamAdmissionState::ReadyToForward,
            Self::Terminal(TerminalState::Rejected(_)) => StreamAdmissionState::Denied,
            Self::Intake(_) | Self::Terminal(_) => StreamAdmissionState::ReadyToForward,
        }
    }
}
