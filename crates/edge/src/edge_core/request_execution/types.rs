use std::{net::SocketAddr, sync::Arc};

use impulse_contracts::{
    IngressProtocol, PluginHeaderLookup, PluginRejection, PluginRejectionReason, RequestDecision,
    RequestId, RouteId, UpstreamId,
};

use super::policy::ResolvedRequestPolicy;
use crate::{
    Metrics,
    routing::decision::RouteDecisionReason,
    runtime::{connection::outcome::AdmissionOutcomeClass, generation::RouteRuntime},
};

pub(crate) type RequestHeaderLookup<'a> = dyn Fn(&str) -> Option<&'a str> + Sync + 'a;

/// Protocol-neutral request data supplied to shared edge execution.
pub(crate) struct RequestExecutionInput<'a> {
    pub(crate) method: &'a str,
    pub(crate) path: &'a str,
    /// Query-free canonical path produced by request validation.
    pub(crate) route_path: &'a str,
    pub(crate) authority: Option<&'a str>,
    pub(crate) peer_address: SocketAddr,
}

/// Request metadata required by the shared compiled-plugin path.
pub(crate) struct PluginRequestExecutionInput<'a> {
    pub(crate) request: RequestExecutionInput<'a>,
    pub(crate) request_id: RequestId,
    pub(crate) generation: u64,
    pub(crate) ingress_protocol: IngressProtocol,
    pub(crate) headers: Option<&'a PluginHeaderLookup<'a>>,
    pub(crate) has_body: bool,
    pub(crate) body_replayable: bool,
}

pub(crate) struct PluginRequestExecutionState<Route> {
    pub(crate) route: Route,
    pub(crate) policy: ResolvedRequestPolicy,
    pub(crate) outcome: PluginRequestExecutionOutcome,
}

pub(crate) enum PluginRequestExecutionOutcome {
    Admitted {
        admission: RequestDecision,
        mutations: Option<impulse_plugins::PluginHeaderMutations>,
    },
    Rejected {
        rejection: PluginRejection,
        observation: PluginTerminalObservation,
    },
    AlreadyExecuted,
}

impl PluginRequestExecutionOutcome {
    pub(crate) fn from_async_decision(
        decision: impulse_plugins::AsyncRequestPluginDecision,
    ) -> Self {
        match decision {
            impulse_plugins::AsyncRequestPluginDecision::Continue => Self::Admitted {
                admission: RequestDecision::AdmitReady,
                mutations: None,
            },
            impulse_plugins::AsyncRequestPluginDecision::Mutate(mutations) => Self::Admitted {
                admission: RequestDecision::AdmitReady,
                mutations: Some(impulse_plugins::PluginHeaderMutations::from_vec(
                    mutations.into_vec(),
                )),
            },
            impulse_plugins::AsyncRequestPluginDecision::Reject(rejection) => Self::Rejected {
                observation: PluginTerminalObservation::from_rejection_reason(rejection.reason()),
                rejection,
            },
        }
    }
}

/// Metadata returned by plugin execution; only the edge completion owner may
/// record it as a terminal request outcome.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub(crate) enum PluginTerminalObservation {
    AuthDenied,
    RateLimited,
    QuotaDenied,
    Failed,
}

impl PluginTerminalObservation {
    pub(crate) const fn from_rejection_reason(reason: PluginRejectionReason) -> Self {
        match reason {
            PluginRejectionReason::ApiKeyMissing
            | PluginRejectionReason::ApiKeyInvalid
            | PluginRejectionReason::JwtMissing
            | PluginRejectionReason::JwtInvalid
            | PluginRejectionReason::JwtClaimsRejected
            | PluginRejectionReason::ExternalAuthDenied => Self::AuthDenied,
            PluginRejectionReason::RateLimited => Self::RateLimited,
            PluginRejectionReason::QuotaDenied => Self::QuotaDenied,
            PluginRejectionReason::JwksUnavailable
            | PluginRejectionReason::ExternalAuthUnavailable
            | PluginRejectionReason::QuotaUnavailable => Self::Failed,
        }
    }

    pub(crate) fn record_and_classify(
        self,
        metrics: &Metrics,
        timed_out: bool,
    ) -> AdmissionOutcomeClass {
        match self {
            Self::AuthDenied => {
                metrics.policy_observations().inc_policy_denied();
                AdmissionOutcomeClass::AuthDenied
            }
            Self::RateLimited => {
                metrics.policy_observations().inc_request_rate_limited();
                AdmissionOutcomeClass::RateLimited
            }
            Self::QuotaDenied => {
                metrics.policy_observations().inc_request_rate_limited();
                AdmissionOutcomeClass::QuotaDenied
            }
            Self::Failed => AdmissionOutcomeClass::Failed { timed_out },
        }
    }

    pub(crate) fn record_external_auth_admitted(metrics: &Metrics) {
        metrics.policy_observations().inc_external_auth_allowed();
    }

    pub(crate) fn record_external_auth_rejection(
        self,
        metrics: &Metrics,
        timed_out: bool,
    ) -> AdmissionOutcomeClass {
        match self {
            Self::AuthDenied => metrics.policy_observations().inc_external_auth_denied(),
            Self::Failed if timed_out => metrics.policy_observations().inc_external_auth_timeout(),
            Self::Failed => metrics.policy_observations().inc_external_auth_error(),
            Self::RateLimited | Self::QuotaDenied => {}
        }
        self.record_and_classify(metrics, timed_out)
    }
}

/// The route selected by the shared routing service before backend selection.
#[derive(Clone)]
pub(crate) struct ResolvedRouteTarget {
    pub(crate) route_id: RouteId,
    pub(crate) upstream_id: UpstreamId,
    pub(crate) upstream_name: Arc<str>,
    pub(crate) matched_path_len: usize,
    pub(crate) host_specific: bool,
    pub(crate) reason: RouteDecisionReason,
    pub(crate) runtime: RouteRuntime,
}
