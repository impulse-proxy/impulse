use std::collections::HashSet;

use super::*;
use crate::runtime::{bundle::RuntimeBundle, policy::TransitionRejection};

pub(super) fn classify_compatibility(
    rejections: &[TransitionRejection],
) -> ReloadCompatibilityClassification {
    if rejections.is_empty() {
        ReloadCompatibilityClassification::LiveReloadable
    } else if rejections.iter().any(TransitionRejection::requires_restart) {
        ReloadCompatibilityClassification::RestartRequired
    } else {
        ReloadCompatibilityClassification::Rejected
    }
}

pub(super) fn snapshot_from_bundle(bundle: &RuntimeBundle) -> ProposedGenerationSnapshot {
    let state = bundle.shared_state.generation_state();
    let mut listener_labels = state
        .listener_runtime_configs
        .keys()
        .cloned()
        .collect::<Vec<_>>();
    listener_labels.sort_unstable();

    ProposedGenerationSnapshot {
        generation: bundle.generation,
        config_path: bundle.startup.config_path.clone(),
        log_level: bundle.startup.log_config.level.clone(),
        listener_labels,
        upstream_count: state.upstream_policies.len(),
        backend_count: state.backend_endpoints.len(),
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub(super) enum ReloadDiffDomain {
    Listeners,
    RoutesUpstreams,
    BackendPolicies,
    AuthAdmissionResilience,
    ObservabilityControlPlane,
}

impl ReloadDiffDomain {
    fn as_str(self) -> &'static str {
        match self {
            Self::Listeners => "listeners",
            Self::RoutesUpstreams => "routes_upstreams",
            Self::BackendPolicies => "backend_policies",
            Self::AuthAdmissionResilience => "auth_admission_resilience",
            Self::ObservabilityControlPlane => "observability_control_plane",
        }
    }
}

pub(super) fn build_reload_diff(
    current: &RuntimeBundle,
    next: &RuntimeBundle,
    rejected_domains: HashSet<ReloadDiffDomain>,
) -> ReloadDiff {
    let specs = [
        (
            ReloadDiffDomain::Listeners,
            summarize_listeners(current),
            summarize_listeners(next),
            listener_fields_changed(current, next),
            false,
        ),
        (
            ReloadDiffDomain::RoutesUpstreams,
            summarize_routes_upstreams(current),
            summarize_routes_upstreams(next),
            route_upstream_fields_changed(current, next),
            false,
        ),
        (
            ReloadDiffDomain::BackendPolicies,
            summarize_backend_policies(current),
            summarize_backend_policies(next),
            backend_policy_fields_changed(current, next),
            backend_tls_material_changed(current, next),
        ),
        (
            ReloadDiffDomain::AuthAdmissionResilience,
            summarize_auth_admission_resilience(current),
            summarize_auth_admission_resilience(next),
            auth_admission_fields_changed(current, next),
            auth_secret_material_changed(current, next),
        ),
        (
            ReloadDiffDomain::ObservabilityControlPlane,
            summarize_observability_control_plane(current),
            summarize_observability_control_plane(next),
            observability_fields_changed(current, next),
            control_api_secret_material_changed(current, next),
        ),
    ];

    let entries = specs
        .into_iter()
        .map(
            |(domain, current_summary, next_summary, fields_changed, secret_material_changed)| {
                let change = if fields_changed {
                    match text_change_kind(&current_summary, &next_summary) {
                        ReloadChangeKind::Unchanged => ReloadChangeKind::Modified,
                        change => change,
                    }
                } else {
                    ReloadChangeKind::Unchanged
                };
                let disposition = if matches!(change, ReloadChangeKind::Unchanged) {
                    ReloadDiffDisposition::NoOp
                } else if rejected_domains.contains(&domain) {
                    ReloadDiffDisposition::RejectedStartupOwned
                } else {
                    ReloadDiffDisposition::Reloadable
                };

                ReloadDiffEntry {
                    domain: domain.as_str().to_string(),
                    change,
                    disposition,
                    summary: format!(
                        "{}: [{}] -> [{}]{}{}",
                        domain.as_str(),
                        current_summary,
                        next_summary,
                        if fields_changed {
                            "; normalized_fields=changed"
                        } else {
                            ""
                        },
                        if secret_material_changed {
                            "; sensitive_values=changed"
                        } else {
                            ""
                        }
                    ),
                    secret_material_changed,
                }
            },
        )
        .collect();

    ReloadDiff { entries }
}

fn summarize_backend_tls_fingerprints(bundle: &RuntimeBundle) -> String {
    let mut upstreams = bundle
        .runtime_config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            let policy = upstream.backend_tls_policy();
            format!(
                "{}:ca_fp={:?}:ca_dir_fp={:?}:client_cert_fp={:?}:client_key_fp={:?}",
                name,
                policy.ca_file_fingerprint_sha256,
                policy.ca_dir_fingerprint_sha256,
                policy
                    .client_certificate
                    .as_ref()
                    .map(|metadata| metadata.fingerprint_sha256.as_str()),
                policy
                    .client_key
                    .as_ref()
                    .map(|metadata| metadata.fingerprint_sha256.as_str()),
            )
        })
        .collect::<Vec<_>>();
    upstreams.sort_unstable();
    upstreams.join(" | ")
}

fn listener_fields_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    fn fields(bundle: &RuntimeBundle) -> Vec<String> {
        let mut fields = bundle
            .runtime_config
            .listeners
            .iter()
            .map(|listener| format!("{:?}", listener))
            .collect::<Vec<_>>();
        fields.extend(
            bundle
                .shared_state
                .shared_services()
                .listener_tls_store
                .snapshot()
                .into_iter()
                .map(|(listener, inventory)| format!("{listener}:{inventory:?}")),
        );
        fields.sort_unstable();
        fields
    }

    fields(current) != fields(next)
}

fn route_upstream_fields_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    fn fields(bundle: &RuntimeBundle) -> Vec<String> {
        let mut fields = bundle
            .runtime_config
            .upstreams
            .iter()
            .map(|(name, upstream)| {
                format!(
                    "{name}:route={:?}:lb={:?}:host={:?}:forwarded={:?}:protocol={:?}:cache={:?}:compression={:?}",
                    upstream.route,
                    upstream.load_balancing,
                    upstream.policy.host,
                    upstream.policy.forwarded_headers,
                    upstream.policy.protocol,
                    upstream.policy.response_cache,
                    upstream.policy.response_compression,
                )
            })
            .collect::<Vec<_>>();
        fields.sort_unstable();
        fields
    }

    fields(current) != fields(next)
}

fn backend_policy_fields_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    fn fields(bundle: &RuntimeBundle) -> Vec<String> {
        let mut fields = bundle
            .runtime_config
            .upstreams
            .iter()
            .map(|(name, upstream)| {
                format!(
                    "{name}:backends={:?}:tls={:?}",
                    upstream.backends,
                    upstream.backend_tls_policy(),
                )
            })
            .collect::<Vec<_>>();
        fields.push(format!(
            "backend_dns_refresh=({}, {})",
            bundle
                .runtime_config
                .performance
                .backend_dns_refresh_enabled,
            bundle
                .runtime_config
                .performance
                .backend_dns_refresh_interval_ms,
        ));
        fields.sort_unstable();
        fields
    }

    fields(current) != fields(next)
        || current
            .runtime_config
            .upstreams
            .iter()
            .any(|(name, upstream)| {
                next.runtime_config
                    .upstreams
                    .get(name)
                    .is_none_or(|candidate| {
                        upstream.backend_tls_policy() != candidate.backend_tls_policy()
                    })
            })
}

fn auth_admission_fields_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    let upstream_auth_changed = current
        .runtime_config
        .upstreams
        .iter()
        .any(|(name, upstream)| {
            next.runtime_config
                .upstreams
                .get(name)
                .is_none_or(|candidate| {
                    upstream.policy.upstream_auth != candidate.policy.upstream_auth
                })
        })
        || current.runtime_config.upstreams.len() != next.runtime_config.upstreams.len();

    let before = &current.runtime_config.policies;
    let after = &next.runtime_config.policies;
    upstream_auth_changed
        || before.admission.adaptive_admission != after.admission.adaptive_admission
        || before.admission.route_queue != after.admission.route_queue
        || before.admission.circuit_breaker != after.admission.circuit_breaker
        || before.admission.retry_budget != after.admission.retry_budget
        || before.admission.brownout != after.admission.brownout
        || before.admission.watchdog != after.admission.watchdog
        || before.admission.protocol != after.admission.protocol
        || before.rate_limits != after.rate_limits
}

fn observability_fields_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    let current_settings = (
        &current.startup.log_config,
        &current.runtime_config.observability,
        current.runtime_config.performance.control_plane_threads,
    );
    let next_settings = (
        &next.startup.log_config,
        &next.runtime_config.observability,
        next.runtime_config.performance.control_plane_threads,
    );
    format!("{current_settings:?}") != format!("{next_settings:?}")
        || current.runtime_config.observability.control_api.auth_token
            != next.runtime_config.observability.control_api.auth_token
        || current
            .runtime_config
            .observability
            .control_api
            .auth_token_ref
            != next.runtime_config.observability.control_api.auth_token_ref
        || current.runtime_config.observability.control_api.auth
            != next.runtime_config.observability.control_api.auth
}

fn backend_tls_material_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    summarize_backend_tls_fingerprints(current) != summarize_backend_tls_fingerprints(next)
}

fn auth_secret_material_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    fn secrets(auth: &impulse_config::runtime::RuntimeAuthPolicy) -> Vec<String> {
        let mut secrets = Vec::new();
        if let Some(api_key) = &auth.api_key {
            secrets.extend(api_key.keys.iter().cloned());
        }
        if let Some(jwt) = &auth.jwt {
            secrets.push(jwt.secret.clone());
            for key in &jwt.static_keys {
                match key {
                    impulse_config::runtime::RuntimeJwtVerificationKey::Pem {
                        public_key_pem,
                        ..
                    } => secrets.push(public_key_pem.clone()),
                    impulse_config::runtime::RuntimeJwtVerificationKey::Jwk { jwk, .. } => {
                        secrets.push(jwk.clone());
                    }
                }
            }
        }
        if let Some(external_auth) = &auth.external_auth {
            match external_auth {
                impulse_config::runtime::RuntimeExternalAuth::Http {
                    endpoint,
                    request_headers,
                    ..
                } => {
                    secrets.push(endpoint.clone());
                    secrets.extend(request_headers.iter().map(|header| header.value.clone()));
                }
                impulse_config::runtime::RuntimeExternalAuth::Oidc {
                    discovery_url,
                    issuer_url,
                    client_secret,
                    request_headers,
                    ..
                } => {
                    secrets.extend(discovery_url.iter().cloned());
                    secrets.extend(issuer_url.iter().cloned());
                    secrets.extend(client_secret.iter().cloned());
                    secrets.extend(request_headers.iter().map(|header| header.value.clone()));
                }
            }
        }
        secrets.sort_unstable();
        secrets
    }

    let mut names = current
        .runtime_config
        .upstreams
        .keys()
        .chain(next.runtime_config.upstreams.keys())
        .collect::<Vec<_>>();
    names.sort_unstable();
    names.dedup();
    names.into_iter().any(|name| {
        let before = current
            .runtime_config
            .upstreams
            .get(name)
            .map(|upstream| secrets(&upstream.policy.upstream_auth));
        let after = next
            .runtime_config
            .upstreams
            .get(name)
            .map(|upstream| secrets(&upstream.policy.upstream_auth));
        before != after
    })
}

fn control_api_secret_material_changed(current: &RuntimeBundle, next: &RuntimeBundle) -> bool {
    fn secrets(bundle: &RuntimeBundle) -> Vec<(String, Option<String>)> {
        let control_api = &bundle.runtime_config.observability.control_api;
        let mut secrets = Vec::with_capacity(control_api.auth.bearer_tokens.len() + 1);
        secrets.push((
            control_api.auth_token.clone().unwrap_or_default(),
            control_api
                .auth_token_ref
                .as_ref()
                .map(|reference| format!("{reference:?}")),
        ));
        secrets.extend(control_api.auth.bearer_tokens.iter().map(|token| {
            (
                token.token.clone(),
                token
                    .token_ref
                    .as_ref()
                    .map(|reference| format!("{reference:?}")),
            )
        }));
        secrets.sort_unstable();
        secrets
    }

    secrets(current) != secrets(next)
}

fn summarize_listeners(bundle: &RuntimeBundle) -> String {
    let mut listeners = bundle
        .runtime_config
        .listeners
        .iter()
        .map(|listener| {
            format!(
                "{}:{:?}:{}:{}:{}:client_auth(enabled={},required={})",
                listener.index,
                listener.source,
                listener.listen.protocol,
                listener.listen.address,
                listener.listen.port,
                listener.tls.client_auth.enabled,
                listener.tls.client_auth.require_client_cert,
            ) + &format!(":tls={:?}", listener.tls)
        })
        .collect::<Vec<_>>();
    listeners.sort_unstable();
    let mut tls_inventory = bundle
        .shared_state
        .shared_services()
        .listener_tls_store
        .snapshot()
        .into_iter()
        .map(|(listener, inventory)| format!("{listener}:{inventory:?}"))
        .collect::<Vec<_>>();
    tls_inventory.sort_unstable();
    format!(
        "listeners=[{}];tls_inventory=[{}]",
        listeners.join(" | "),
        tls_inventory.join(" | ")
    )
}

fn summarize_routes_upstreams(bundle: &RuntimeBundle) -> String {
    let mut upstreams = bundle
        .runtime_config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            format!(
                "{}:{}:{:?}:{:?}:{:?}:{}:{:?}:cache(bytes={},entries={}):lb={:?}:policy(host={:?},forwarded={:?},protocol={:?},compression={:?})",
                name,
                upstream.load_balancing.strategy.canonical_name(),
                upstream.route.host,
                upstream.route.path_prefix,
                upstream.route.method,
                upstream.policy.protocol.0.allow_connect,
                upstream.load_balancing.key_spec,
                upstream.policy.response_cache.max_bytes,
                upstream.policy.response_cache.max_entries,
                upstream.load_balancing,
                upstream.policy.host,
                upstream.policy.forwarded_headers,
                upstream.policy.protocol,
                upstream.policy.response_compression,
            )
        })
        .collect::<Vec<_>>();
    upstreams.sort_unstable();
    upstreams.join(" | ")
}

fn summarize_backend_policies(bundle: &RuntimeBundle) -> String {
    let mut upstreams = bundle
        .runtime_config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            let backend_ids = upstream
                .backends
                .iter()
                .map(|backend| {
                    format!(
                        "{}:{}:{}:{:?}:{:?}:{:?}:health={:?}:endpoint={:?}",
                        backend.backend.id,
                        backend.backend.address,
                        backend.backend.weight,
                        backend.backend.protocol,
                        backend.endpoint.transport_kind,
                        backend.endpoint.address_kind,
                        backend.health_check,
                        backend.endpoint,
                    )
                })
                .collect::<Vec<_>>()
                .join(",");
            format!(
                "{}:tls(v={},sni={},ca_file={:?},ca_fp={:?},ca_dir={:?},ca_dir_fp={:?},client_cert_fp={:?},client_key_fp={:?}):dns(enabled={},refresh={}s):{}",
                name,
                upstream.backend_tls_policy().verify_certificates,
                upstream.backend_tls_policy().strict_sni,
                upstream.backend_tls_policy().ca_file,
                upstream.backend_tls_policy().ca_file_fingerprint_sha256,
                upstream.backend_tls_policy().ca_dir,
                upstream.backend_tls_policy().ca_dir_fingerprint_sha256,
                upstream
                    .backend_tls_policy()
                    .client_certificate
                    .as_ref()
                    .map(|metadata| metadata.fingerprint_sha256.as_str()),
                upstream
                    .backend_tls_policy()
                    .client_key
                    .as_ref()
                    .map(|metadata| metadata.fingerprint_sha256.as_str()),
                bundle
                    .runtime_config
                    .performance
                    .backend_dns_refresh_enabled,
                bundle
                    .runtime_config
                    .performance
                    .backend_dns_refresh_interval_ms
                    / 1000,
                backend_ids
            )
        })
        .collect::<Vec<_>>();
    upstreams.sort_unstable();
    upstreams.join(" | ")
}

fn summarize_auth_admission_resilience(bundle: &RuntimeBundle) -> String {
    let mut auth = bundle
        .runtime_config
        .upstreams
        .iter()
        .map(|(name, upstream)| {
            let jwt_mode = upstream
                .policy
                .upstream_auth
                .jwt
                .as_ref()
                .map(runtime_jwt_summary_mode)
                .unwrap_or("none");
            let jwt_algorithms = upstream
                .policy
                .upstream_auth
                .jwt
                .as_ref()
                .map(|jwt| {
                    jwt.allowed_algorithms
                        .iter()
                        .map(|algorithm| match algorithm {
                            impulse_config::config::JwtAlgorithm::Hs256 => "HS256",
                            impulse_config::config::JwtAlgorithm::Rs256 => "RS256",
                            impulse_config::config::JwtAlgorithm::Es256 => "ES256",
                        })
                        .collect::<Vec<_>>()
                        .join(",")
                })
                .unwrap_or_default();
            let jwks_configured = upstream
                .policy
                .upstream_auth
                .jwt
                .as_ref()
                .is_some_and(|jwt| jwt.jwks_url.is_some());
            let external_auth_summary = match upstream.policy.upstream_auth.external_auth.as_ref() {
                Some(impulse_config::runtime::RuntimeExternalAuth::Http {
                    timeout,
                    failure_mode,
                    ..
                }) => format!(
                    "http(timeout_ms={},failure_mode={failure_mode:?})",
                    timeout.as_millis()
                ),
                Some(impulse_config::runtime::RuntimeExternalAuth::Oidc {
                    timeout,
                    failure_mode,
                    ..
                }) => format!(
                    "oidc(timeout_ms={},failure_mode={failure_mode:?})",
                    timeout.as_millis()
                ),
                None => "none".to_string(),
            };
            format!(
                "{}:api_key={}:jwt={}:jwt_mode={}:jwt_algs={}:jwks_configured={}:external={}:scopes={}:roles={}",
                name,
                upstream.policy.upstream_auth.api_key.is_some(),
                upstream.policy.upstream_auth.jwt.is_some(),
                jwt_mode,
                jwt_algorithms,
                jwks_configured,
                external_auth_summary,
                upstream.policy.upstream_auth.required_scopes.join(","),
                upstream.policy.upstream_auth.required_roles.join(","),
            )
        })
        .collect::<Vec<_>>();
    auth.sort_unstable();

    let admission = &bundle.runtime_config.policies.admission;
    let rate_limits = &bundle.runtime_config.policies.rate_limits;
    let resilience = format!(
        "adaptive={:?};route_queue(default={},global={},caps={:?});circuit={:?};retry(enabled={},ratio={}%,per_route={:?});brownout={:?};watchdog(enabled={},check_interval={:?},stall_timeout={:?},error_rate={}%,min_requests={},overload={}%,windows={},drain_grace={:?},restart_cooldown={:?},restart_command_configured={});protocol={:?};scoped_rate_limits={:?};quota(enabled={},enforcement={:?},failure_policy={:?},policies={:?},backend_kind={},redis_endpoint_configured={},local_fallback={:?})",
        admission.adaptive_admission,
        admission.route_queue.default_cap,
        admission.route_queue.global_cap,
        sorted_map_entries(&admission.route_queue.caps),
        admission.circuit_breaker,
        admission.retry_budget.enabled,
        admission.retry_budget.ratio_percent,
        sorted_map_entries(&admission.retry_budget.per_route_ratio_percent),
        admission.brownout,
        admission.watchdog.enabled,
        admission.watchdog.check_interval,
        admission.watchdog.poll_stall_timeout,
        admission.watchdog.timeout_error_rate_percent,
        admission.watchdog.min_requests_per_window,
        admission.watchdog.overload_inflight_percent,
        admission.watchdog.unhealthy_consecutive_windows,
        admission.watchdog.drain_grace,
        admission.watchdog.restart_cooldown,
        !admission.watchdog.restart_command.is_empty(),
        admission.protocol,
        rate_limits.scoped_limits,
        rate_limits.quota.enabled,
        rate_limits.quota.enforcement,
        rate_limits.quota.backend_failure_policy,
        rate_limits.quota.policies,
        match &rate_limits.quota.backend {
            impulse_config::runtime::RuntimeQuotaCounterBackend::InMemory { .. } => "in_memory",
            impulse_config::runtime::RuntimeQuotaCounterBackend::Redis { .. } => "redis",
        },
        matches!(
            &rate_limits.quota.backend,
            impulse_config::runtime::RuntimeQuotaCounterBackend::Redis { .. }
        ),
        rate_limits.quota.local_fallback,
    );

    format!("auth=[{}]; policies=[{}]", auth.join(" | "), resilience)
}

fn runtime_jwt_summary_mode(jwt: &impulse_config::runtime::RuntimeJwtAuth) -> &'static str {
    let has_hs256 = !jwt.secret.is_empty();
    let has_static_asymmetric = !jwt.static_keys.is_empty();
    let has_jwks = jwt.jwks_url.is_some();
    match (has_hs256, has_static_asymmetric, has_jwks) {
        (true, false, false) => "hs256_only",
        (false, true, false) => "static_asymmetric",
        (false, false, true) => "remote_jwks",
        (false, true, true) => "hybrid_asymmetric",
        (true, true, false) | (true, false, true) | (true, true, true) => "hybrid",
        (false, false, false) => "unconfigured",
    }
}

fn summarize_observability_control_plane(bundle: &RuntimeBundle) -> String {
    let startup = bundle.startup();
    let observability = &bundle.runtime_config.observability;
    let performance = &bundle.runtime_config.performance;
    format!(
        "log(level={},format={:?},file_enabled={},file_path={},access={:?});control_api={:?};metrics={:?};routing={:?};tracing(enabled={},service={},otlp_configured={},ratio={});control_plane_threads={}",
        startup.log_config.level,
        startup.log_config.format,
        startup.log_config.file.enabled,
        startup.log_config.file.path,
        startup.log_config.access,
        observability.control_api,
        observability.metrics,
        observability.routing,
        observability.tracing.enabled,
        observability.tracing.service_name,
        observability.tracing.otlp_endpoint.is_some(),
        observability.tracing.sample_ratio,
        performance.control_plane_threads,
    )
}

fn sorted_map_entries<K: std::fmt::Debug + Ord, V: std::fmt::Debug>(
    entries: &std::collections::HashMap<K, V>,
) -> Vec<String> {
    let mut entries = entries
        .iter()
        .map(|(key, value)| format!("{key:?}:{value:?}"))
        .collect::<Vec<_>>();
    entries.sort_unstable();
    entries
}

fn text_change_kind(current: &str, next: &str) -> ReloadChangeKind {
    if current == next {
        ReloadChangeKind::Unchanged
    } else if current.is_empty() && !next.is_empty() {
        ReloadChangeKind::Added
    } else if !current.is_empty() && next.is_empty() {
        ReloadChangeKind::Removed
    } else {
        ReloadChangeKind::Modified
    }
}

pub(super) fn rejected_startup_owned_domains(
    rejected_changes: &[RejectedChange],
) -> HashSet<ReloadDiffDomain> {
    rejected_changes
        .iter()
        .filter(|rejection| rejection.kind == RejectedChangeKind::RestartRequired)
        .filter_map(|rejection| rejection.field_path.as_deref())
        .filter_map(|field_path| {
            if field_path.starts_with("log.")
                || field_path.starts_with("observability.tracing.")
                || field_path == "performance.control_plane_threads"
            {
                Some(ReloadDiffDomain::ObservabilityControlPlane)
            } else if field_path.starts_with("upstreams[].cache.") {
                Some(ReloadDiffDomain::RoutesUpstreams)
            } else {
                None
            }
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reload_diff_reports_noop_when_no_effective_changes_exist() {
        assert!(ReloadDiff::default().is_noop());

        let diff = ReloadDiff {
            entries: vec![ReloadDiffEntry {
                domain: "observability.metrics".to_string(),
                change: ReloadChangeKind::Unchanged,
                disposition: ReloadDiffDisposition::NoOp,
                summary: "no effective change".to_string(),
                secret_material_changed: false,
            }],
        };
        assert!(diff.is_noop());
    }

    #[test]
    fn compatibility_classification_distinguishes_reloadable_restart_required_and_rejected() {
        assert_eq!(
            classify_compatibility(&[]),
            ReloadCompatibilityClassification::LiveReloadable
        );

        let restart_required = [TransitionRejection::restart_required(
            "performance.worker_threads",
            "1",
            "8",
        )];
        assert_eq!(
            classify_compatibility(&restart_required),
            ReloadCompatibilityClassification::RestartRequired
        );

        let rejected = [TransitionRejection::resource_preflight_failed(
            "metrics listener",
            "127.0.0.1:9090",
            "bind conflict on 127.0.0.1:9090",
        )];
        assert_eq!(
            classify_compatibility(&rejected),
            ReloadCompatibilityClassification::Rejected
        );
    }
}
