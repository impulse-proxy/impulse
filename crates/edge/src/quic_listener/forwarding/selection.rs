use std::{borrow::Cow, sync::Arc};

use impulse_config::{backend_endpoint::BackendEndpoint, runtime::RuntimeBackendTlsPolicy};
use impulse_contracts::BackendId;
use impulse_errors::{PoolError, ProxyError, RequestFailure};
use impulse_lb::{
    BackendSelectionInput, LoadBalancingStrategy,
    pingora_backend::{BackendSelectionState, GenerationSelector},
};
use smallvec::SmallVec;

use super::{
    super::Http3Service,
    resolve::{BackendSelection, TargetResolutionRequest},
};
use crate::{
    Metrics,
    resilience::circuit_breaker::{CircuitBreakerPermit, CircuitBreakers},
};

/// Selects an eligible backend without coupling the choice to an upstream wire protocol.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct ForwardingSelectionService;

pub(crate) struct BackendCandidate {
    pub(crate) id: BackendId,
    pub(crate) address: Arc<str>,
    pub(crate) index: usize,
    pub(crate) transport_identity: Arc<BackendEndpoint>,
    pub(crate) admission_state: Arc<BackendSelectionState>,
}

fn transport_identity_for_backend(
    id: BackendId,
    address: &str,
    identities: &[Arc<BackendEndpoint>],
) -> Option<Arc<BackendEndpoint>> {
    identities.get(id.get() as usize).cloned().or_else(|| {
        #[cfg(test)]
        {
            return BackendEndpoint::parse(address).ok().map(Arc::new);
        }
        #[cfg(not(test))]
        {
            let _ = address;
            None
        }
    })
}

/// Per-selection scope shared by every backend pick for one request.
#[derive(Clone, Copy)]
pub(crate) struct SelectionScope {
    pub(crate) generation: u64,
    pub(crate) begin_request: bool,
    pub(crate) worker_slot: usize,
}

impl ForwardingSelectionService {
    pub(crate) fn select_backend(
        request: &TargetResolutionRequest<'_>,
        selector: &GenerationSelector<RuntimeBackendTlsPolicy>,
        backend_transport_identities: &[Arc<BackendEndpoint>],
        scope: SelectionScope,
        metrics: &Metrics,
    ) -> Result<BackendSelection, ProxyError> {
        let lb_key = match selector.lb_strategy() {
            LoadBalancingStrategy::ConsistentHash | LoadBalancingStrategy::StickyCid => {
                Http3Service::resolve_lb_key_for_runtime_request(
                    selector.lb_strategy(),
                    selector.lb_key_spec(),
                    request,
                )
                .value
            }
            _ => Cow::Borrowed(""),
        };
        let backend_lb = selector.lb_strategy().canonical_name();
        let Some(selected) = Self::select_backend_excluding(
            selector,
            backend_transport_identities,
            BackendSelectionInput::new(scope.generation, lb_key.as_ref(), &[], scope.begin_request)
                .with_worker_slot(scope.worker_slot),
            metrics,
        )?
        else {
            return Err(ProxyError::RequestTransport(
                RequestFailure::NoHealthyServers,
            ));
        };
        Ok(BackendSelection {
            backend_id: selected.id,
            backend_addr: selected.address,
            backend_index: selected.index,
            transport_identity: selected.transport_identity,
            backend_lb,
            lb_key: lb_key.into_owned(),
        })
    }

    pub(crate) fn select_backend_excluding(
        selector: &GenerationSelector<RuntimeBackendTlsPolicy>,
        backend_transport_identities: &[Arc<BackendEndpoint>],
        input: BackendSelectionInput<'_>,
        metrics: &Metrics,
    ) -> Result<Option<BackendCandidate>, ProxyError> {
        if selector.generation() != input.generation() {
            metrics
                .runtime_observations()
                .inc_pingora_lb_selector_failure();
            return Err(ProxyError::Transport(format!(
                "selector generation {} does not match runtime generation {}",
                selector.generation(),
                input.generation()
            )));
        }
        let mut excluded = SmallVec::<[BackendId; 4]>::from_slice(input.excluded_backend_ids());
        loop {
            let Some(selected) = selector.select_excluding_for_worker(
                input.request_key(),
                &excluded,
                input.worker_slot(),
            ) else {
                metrics
                    .runtime_observations()
                    .inc_pingora_lb_selector_failure();
                return Ok(None);
            };
            if selected.generation() != input.generation() {
                metrics
                    .runtime_observations()
                    .inc_pingora_lb_selector_failure();
                return Err(ProxyError::Transport(format!(
                    "Pingora selector generation {} does not match runtime generation {generation}",
                    selected.generation(),
                    generation = input.generation()
                )));
            }
            let index = selected.index();
            let id = selected.runtime_id();
            let address = selected.configured_address();
            let Some(transport_identity) =
                transport_identity_for_backend(id, &address, backend_transport_identities)
            else {
                return Err(ProxyError::RequestTransport(
                    RequestFailure::UnknownBackendTransportIdentity,
                ));
            };
            let admitted = if input.begin_request() {
                selected.try_admit_request()
            } else {
                selected.can_admit_request()
            };
            if !admitted {
                selector.set_backend_enabled(id, false);
                excluded.push(id);
                continue;
            }
            if input.begin_request() {
                selected.begin_request();
            }
            metrics.runtime_observations().inc_pingora_lb_selection();
            return Ok(Some(BackendCandidate {
                id,
                address: selected.configured_address_arc(),
                index,
                transport_identity,
                admission_state: selected.admission_state(),
            }));
        }
    }

    pub(super) fn allow_backend_request<'a>(
        circuit_breakers: &'a CircuitBreakers,
        backend_id: BackendId,
        backend_addr: &str,
    ) -> Result<CircuitBreakerPermit<'a>, ProxyError> {
        circuit_breakers
            .allow_request(backend_id)
            .ok_or_else(|| ProxyError::Pool(PoolError::CircuitOpen(backend_addr.to_string())))
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Arc;

    use impulse_config::backend_endpoint::BackendEndpoint;
    use impulse_contracts::BackendId;

    use super::transport_identity_for_backend;

    #[test]
    fn transport_identity_is_borrowed_from_the_selected_generation() {
        let first_generation = [Arc::new(
            BackendEndpoint::parse("http://first.example:8080").expect("first endpoint"),
        )];
        let next_generation = [Arc::new(
            BackendEndpoint::parse("http://next.example:8080").expect("next endpoint"),
        )];

        let first = transport_identity_for_backend(
            BackendId::new(0),
            "ignored.example:8080",
            &first_generation,
        )
        .expect("first generation identity");
        let next = transport_identity_for_backend(
            BackendId::new(0),
            "ignored.example:8080",
            &next_generation,
        )
        .expect("next generation identity");

        assert!(Arc::ptr_eq(&first, &first_generation[0]));
        assert!(Arc::ptr_eq(&next, &next_generation[0]));
        assert_eq!(first.authority_host(), "first.example");
        assert_eq!(next.authority_host(), "next.example");
    }
}
