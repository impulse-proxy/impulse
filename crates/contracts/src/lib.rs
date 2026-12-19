//! Dependency-light contracts shared across Impulse runtime crates.
//!
//! This crate contains shared data types and protocol-level predicates.
//! Runtime services, configuration loading, protocol implementations, and
//! infrastructure dependencies belong to their owning crates.

#![forbid(unsafe_code)]
#![deny(unused_crate_dependencies)]
#![warn(unreachable_pub)]

mod identity;
mod outcome;
mod plugin;
mod request;
mod response;
mod tunnel;

pub use identity::{
    BackendId, BackendIdentity, IngressProtocol, ListenerId, RequestId, RouteId, SpanId, TraceId,
    UpstreamId,
};
pub use outcome::{
    AdmissionOutcomeKind, AlternateBackendFailureReason, BackendFailureReason,
    BackendHealthObservationOutcome, BackendHealthObservationSource, CancellationReason,
    CompletionReason, HealthFailureReason, RejectionReason, RetryAttemptTelemetryReason,
    RetryPolicyDenialReason, TerminalReason, TimeoutReason, UpstreamRetryReason,
    UpstreamTerminalErrorKind,
};
pub use plugin::{
    PluginActivationOutcome, PluginCacheView, PluginConnectionView, PluginExecutionObservation,
    PluginExecutionOutcome, PluginHeaderLookup, PluginHeaderMutation, PluginHeaderMutationError,
    PluginKind, PluginPhase, PluginRejection, PluginRejectionError, PluginRejectionReason,
    PluginRequestView, PluginResponseHeader, PluginResponseMetadataView, PluginResponseView,
    PluginScope, PluginStateOwnership, ScopedRateLimitOutcome,
};
pub use request::{
    AuthChallengeKind, BoundedRejectionResponse, HeaderMutation, HeaderMutationRef,
    OverloadDecision, OverloadDecisionReason, RateLimitedDecision, RequestDecision,
    RequestHeadView, UnauthorizedDecision,
};
pub use response::response_status_forbids_body;
pub use tunnel::TunnelMode;
