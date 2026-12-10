use std::{future::Future, time::Instant};

#[cfg(feature = "api-key-auth")]
use impulse_contracts::AuthChallengeKind;
use impulse_contracts::{
    PluginExecutionObservation, PluginExecutionOutcome, PluginHeaderMutation, PluginPhase,
    PluginRejection, PluginRejectionReason, PluginRequestView,
};
#[cfg(feature = "api-key-auth")]
use impulse_policy::{ApiKeyAuthorization, ApiKeyPolicyInput, evaluate_api_key};
use smallvec::SmallVec;

#[cfg(feature = "scoped-rate-limit")]
use crate::rate_limit::ScopedRateLimitDecision;
use crate::{CompiledAsyncRequestPlugin, CompiledPluginPlan, CompiledRequestPlugin};

/// Request-owned guard preventing asynchronous policy work from running again
/// during retries.
#[derive(Debug, Default)]
pub struct AsyncRequestPluginExecutionGuard {
    started: bool,
}

/// One asynchronous plugin's decision for the current request phase.
#[derive(Debug, Eq, PartialEq)]
pub enum AsyncRequestPluginDecision {
    Continue,
    Mutate(Box<[PluginHeaderMutation]>),
    Reject(PluginRejection),
}

/// Header mutations produced by request plugins.
///
/// Two inline slots cover the common case without a heap allocation. A larger
/// inline capacity would make the execution-result enums below large enough to
/// trip `clippy::large_enum_variant`, which costs more than it saves on the
/// paths that reject or add no mutations.
pub type PluginHeaderMutations = SmallVec<[PluginHeaderMutation; 2]>;

/// Host-owned result of executing the asynchronous request phase.
#[derive(Debug, Eq, PartialEq)]
pub enum AsyncRequestPluginExecution {
    Continue {
        mutations: Option<PluginHeaderMutations>,
    },
    Reject(PluginRejection),
    AlreadyExecuted,
}

/// One synchronous plugin's decision for the current request phase.
#[derive(Debug, Eq, PartialEq)]
pub enum SynchronousRequestPluginDecision {
    Continue,
    Mutate(Box<[PluginHeaderMutation]>),
    Reject(PluginRejection),
}

/// Host-owned result of executing the synchronous request phase.
#[derive(Debug, Eq, PartialEq)]
pub enum SynchronousRequestPluginExecution {
    Continue {
        mutations: Option<PluginHeaderMutations>,
    },
    Reject(PluginRejection),
}

/// Executes the generation-compiled synchronous request chain in plan order.
///
/// The evaluator is statically dispatched so the hot path does not require a
/// trait object or boxed hook. Headers remain available through the borrowed
/// lookup in `request`; this runner never materializes a header map.
#[must_use]
pub fn execute_synchronous_request_plugins<'a>(
    plan: &CompiledPluginPlan,
    request: PluginRequestView<'a>,
    mut observe: impl FnMut(PluginExecutionObservation),
    mut _evaluate: impl FnMut(
        &CompiledRequestPlugin,
        PluginRequestView<'a>,
    ) -> SynchronousRequestPluginDecision,
) -> SynchronousRequestPluginExecution {
    let plugins = plan.request_gate();
    if plugins.is_empty() {
        return SynchronousRequestPluginExecution::Continue { mutations: None };
    }

    let mut mutations = None;
    for plugin in plugins {
        #[cfg(feature = "scoped-rate-limit")]
        let mut scoped_rate_limit_outcome = None;
        #[cfg(not(feature = "scoped-rate-limit"))]
        let scoped_rate_limit_outcome = None;
        let decision = match plugin {
            #[cfg(feature = "api-key-auth")]
            CompiledRequestPlugin::ApiKeyAuth(policy) => match evaluate_api_key(
                ApiKeyPolicyInput::new(&policy.header_name, &policy.accepted_keys),
                request.headers,
            ) {
                ApiKeyAuthorization::Authorized => SynchronousRequestPluginDecision::Continue,
                ApiKeyAuthorization::Missing => {
                    SynchronousRequestPluginDecision::Reject(PluginRejection::unauthorized(
                        PluginRejectionReason::ApiKeyMissing,
                        AuthChallengeKind::ApiKey,
                    ))
                }
                ApiKeyAuthorization::Invalid => {
                    SynchronousRequestPluginDecision::Reject(PluginRejection::unauthorized(
                        PluginRejectionReason::ApiKeyInvalid,
                        AuthChallengeKind::ApiKey,
                    ))
                }
            },
            #[cfg(feature = "scoped-rate-limit")]
            CompiledRequestPlugin::ScopedRateLimit(compiled) => match compiled.evaluate(request) {
                ScopedRateLimitDecision::Deny {
                    retry_after_seconds,
                    reason,
                } => {
                    scoped_rate_limit_outcome = Some(reason);
                    SynchronousRequestPluginDecision::Reject(PluginRejection::rate_limited(
                        retry_after_seconds,
                    ))
                }
                ScopedRateLimitDecision::OverflowSkipped => {
                    scoped_rate_limit_outcome =
                        Some(impulse_contracts::ScopedRateLimitOutcome::OverflowSkipped);
                    SynchronousRequestPluginDecision::Continue
                }
                ScopedRateLimitDecision::Admit => {
                    scoped_rate_limit_outcome =
                        Some(impulse_contracts::ScopedRateLimitOutcome::Allowed);
                    SynchronousRequestPluginDecision::Continue
                }
            },
            #[cfg(feature = "jwt-auth")]
            CompiledRequestPlugin::JwtAuth(_) => _evaluate(plugin, request),
            #[cfg(not(any(
                feature = "api-key-auth",
                feature = "jwt-auth",
                feature = "scoped-rate-limit"
            )))]
            CompiledRequestPlugin::Unavailable(unavailable) => match *unavailable {},
        };
        observe(PluginExecutionObservation {
            kind: plugin.kind(),
            phase: PluginPhase::RequestGate,
            outcome: request_decision_outcome(&decision),
            scoped_rate_limit_outcome,
            async_duration: None,
        });
        match decision {
            SynchronousRequestPluginDecision::Continue => {}
            SynchronousRequestPluginDecision::Mutate(plugin_mutations) => {
                if !plugin_mutations.is_empty() {
                    mutations
                        .get_or_insert_with(SmallVec::new)
                        .extend(plugin_mutations);
                }
            }
            SynchronousRequestPluginDecision::Reject(rejection) => {
                return SynchronousRequestPluginExecution::Reject(rejection);
            }
        }
    }

    SynchronousRequestPluginExecution::Continue { mutations }
}

/// Executes compiled asynchronous plugins once for the client request.
///
/// The request-owned guard is marked before the first await, so retry attempts
/// cannot repeat authentication, consume quota again, or duplicate mutations.
#[must_use]
pub async fn execute_async_request_plugins<'a, Evaluate, Evaluation>(
    guard: &mut AsyncRequestPluginExecutionGuard,
    plan: &'a CompiledPluginPlan,
    request: PluginRequestView<'a>,
    measure_duration: bool,
    mut observe: impl FnMut(PluginExecutionObservation),
    mut evaluate: Evaluate,
) -> AsyncRequestPluginExecution
where
    Evaluate: FnMut(&'a CompiledAsyncRequestPlugin, PluginRequestView<'a>) -> Evaluation,
    Evaluation: Future<Output = AsyncRequestPluginDecision>,
{
    let plugins = plan.async_request_gate();
    if plugins.is_empty() {
        return AsyncRequestPluginExecution::Continue { mutations: None };
    }
    if guard.started {
        return AsyncRequestPluginExecution::AlreadyExecuted;
    }
    guard.started = true;

    let mut mutations = None;
    for plugin in plugins {
        let started_at = measure_duration.then(Instant::now);
        let decision = evaluate(plugin, request).await;
        observe(PluginExecutionObservation {
            kind: plugin.kind(),
            phase: PluginPhase::AsyncRequestGate,
            outcome: async_request_decision_outcome(&decision),
            scoped_rate_limit_outcome: None,
            async_duration: started_at.map(|started_at| started_at.elapsed()),
        });
        match decision {
            AsyncRequestPluginDecision::Continue => {}
            AsyncRequestPluginDecision::Mutate(plugin_mutations) => {
                if !plugin_mutations.is_empty() {
                    mutations
                        .get_or_insert_with(SmallVec::new)
                        .extend(plugin_mutations);
                }
            }
            AsyncRequestPluginDecision::Reject(rejection) => {
                return AsyncRequestPluginExecution::Reject(rejection);
            }
        }
    }

    AsyncRequestPluginExecution::Continue { mutations }
}

fn rejection_outcome(reason: PluginRejectionReason) -> PluginExecutionOutcome {
    match reason {
        PluginRejectionReason::JwksUnavailable
        | PluginRejectionReason::ExternalAuthUnavailable
        | PluginRejectionReason::QuotaUnavailable => PluginExecutionOutcome::Fail,
        _ => PluginExecutionOutcome::Reject,
    }
}

fn request_decision_outcome(decision: &SynchronousRequestPluginDecision) -> PluginExecutionOutcome {
    match decision {
        SynchronousRequestPluginDecision::Continue
        | SynchronousRequestPluginDecision::Mutate(_) => PluginExecutionOutcome::Continue,
        SynchronousRequestPluginDecision::Reject(rejection) => {
            rejection_outcome(rejection.reason())
        }
    }
}

fn async_request_decision_outcome(decision: &AsyncRequestPluginDecision) -> PluginExecutionOutcome {
    match decision {
        AsyncRequestPluginDecision::Continue | AsyncRequestPluginDecision::Mutate(_) => {
            PluginExecutionOutcome::Continue
        }
        AsyncRequestPluginDecision::Reject(rejection) => rejection_outcome(rejection.reason()),
    }
}

#[cfg(all(test, feature = "external-auth"))]
mod tests {
    use std::{
        future::Future,
        net::{IpAddr, Ipv4Addr, SocketAddr},
        sync::atomic::{AtomicUsize, Ordering},
        task::{Context, Poll, Wake, Waker},
        time::Duration,
    };

    use impulse_contracts::{IngressProtocol, PluginRequestView, RouteId};

    use super::*;
    use crate::{ExternalAuthFailureModeInput, ExternalAuthInput, RouteExecutionClass};

    fn run_ready<F: Future>(future: F) -> F::Output {
        struct NoopWake;

        impl Wake for NoopWake {
            fn wake(self: std::sync::Arc<Self>) {}
        }

        let waker = Waker::from(std::sync::Arc::new(NoopWake));
        let mut context = Context::from_waker(&waker);
        let mut future = std::pin::pin!(future);
        match future.as_mut().poll(&mut context) {
            Poll::Ready(output) => output,
            Poll::Pending => panic!("test future should complete without yielding"),
        }
    }

    #[test]
    fn async_request_plugins_execute_once_per_guard() {
        let plan = CompiledPluginPlan::new(
            RouteExecutionClass::AsynchronousPolicy,
            vec![],
            vec![CompiledAsyncRequestPlugin::ExternalAuth(
                ExternalAuthInput::Http {
                    endpoint: "http://127.0.0.1:1/auth".to_string(),
                    request_headers: Box::default(),
                    response_header_allowlist: Box::default(),
                    timeout: Duration::from_secs(1),
                    failure_mode: ExternalAuthFailureModeInput::FailClosed,
                },
            )],
            vec![],
            vec![],
        );
        let request = PluginRequestView {
            request_id: 1,
            generation: 1,
            worker_slot: 0,
            runtime_route_id: RouteId::new(0),
            route_id: Some("api"),
            upstream_name: "api",
            method: "GET",
            path: "/",
            authority: Some("api.example.com"),
            peer_address: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 12345),
            headers: None,
            has_body: false,
            body_replayable: true,
            ingress_protocol: IngressProtocol::Http3,
        };
        let evaluations = AtomicUsize::new(0);
        let mut guard = AsyncRequestPluginExecutionGuard::default();

        let first = run_ready(execute_async_request_plugins(
            &mut guard,
            &plan,
            request,
            false,
            |_| {},
            |_, _| {
                evaluations.fetch_add(1, Ordering::Relaxed);
                std::future::ready(AsyncRequestPluginDecision::Continue)
            },
        ));
        let retry = run_ready(execute_async_request_plugins(
            &mut guard,
            &plan,
            request,
            false,
            |_| {},
            |_, _| {
                evaluations.fetch_add(1, Ordering::Relaxed);
                std::future::ready(AsyncRequestPluginDecision::Continue)
            },
        ));

        assert!(matches!(
            first,
            AsyncRequestPluginExecution::Continue { .. }
        ));
        assert_eq!(retry, AsyncRequestPluginExecution::AlreadyExecuted);
        assert_eq!(evaluations.load(Ordering::Relaxed), 1);
    }
}
