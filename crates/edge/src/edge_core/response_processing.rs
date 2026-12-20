#[cfg(feature = "response-cache")]
use std::time::SystemTime;

use http::{HeaderMap, HeaderName, HeaderValue, StatusCode};
use impulse_bridge::response::{
    ResponseBodyMode, ResponseBodyPolicy, ResponseNormalizationInput, ResponseProtocolConstraints,
    UpstreamResponseView, normalize_upstream_response,
};
use impulse_config::config::is_protected_routing_header_name;
#[cfg(any(feature = "response-cache", feature = "response-compression"))]
use impulse_contracts::PluginRequestView;
#[cfg(any(feature = "response-cache", feature = "response-compression"))]
use impulse_contracts::PluginResponseMetadataView;
#[cfg(feature = "response-compression")]
use impulse_contracts::PluginResponseView;
#[cfg(feature = "response-cache")]
use impulse_contracts::{PluginCacheView, PluginPhase};
#[cfg(feature = "response-cache")]
use impulse_plugins::CachePluginFillDecision;
#[cfg(any(feature = "response-cache", feature = "response-compression"))]
use impulse_plugins::CompiledPluginPlan;
#[cfg(any(feature = "response-cache", feature = "response-compression"))]
use impulse_plugins::RouteExecutionClass;
#[cfg(feature = "response-cache")]
use impulse_plugins::{CachePluginDecision, CompiledCachePlugin, execute_cache_plugins};
#[cfg(feature = "response-compression")]
use impulse_plugins::{CompiledResponsePlugin, ResponsePluginDecision, execute_response_plugins};
#[cfg(feature = "response-cache")]
use impulse_policy::{ResponseCacheBypassReason, ResponseCacheRepresentation};
#[cfg(feature = "response-compression")]
use impulse_policy::{
    ResponseCompressionAction, ResponseCompressionBypassReason, ResponseCompressionEvaluation,
};

#[derive(Clone, Debug)]
pub(crate) struct ResponseProcessingResult {
    pub(crate) headers: HeaderMap,
    pub(crate) body_forwarding_enabled: bool,
    pub(crate) emit_end_stream_on_headers: bool,
    #[cfg(feature = "response-compression")]
    pub(crate) compression: ResponseCompressionEvaluation,
    #[cfg(feature = "response-cache")]
    pub(crate) cache: CachePluginFillDecision,
}

pub(crate) struct RouteDecisionHeader<'a> {
    pub(crate) enabled: bool,
    pub(crate) expose_header: bool,
    pub(crate) header_name: &'a str,
    pub(crate) include_reason: bool,
    pub(crate) upstream_name: Option<&'a str>,
    pub(crate) route_path_len: Option<usize>,
    pub(crate) route_host_specific: Option<bool>,
    pub(crate) route_reason: Option<&'a crate::routing::decision::RouteDecisionReason>,
    pub(crate) backend_lb: Option<&'a str>,
}

pub(crate) fn apply_route_decision_header(
    headers: &mut HeaderMap,
    decision: RouteDecisionHeader<'_>,
) {
    let Ok(header_name) = HeaderName::from_bytes(decision.header_name.trim().as_bytes()) else {
        return;
    };
    if is_protected_routing_header_name(header_name.as_str()) {
        return;
    }
    headers.remove(&header_name);
    if !decision.enabled || !decision.expose_header {
        return;
    }
    let Some(upstream_name) = decision.upstream_name else {
        return;
    };

    let reason = if decision.include_reason {
        decision.route_reason.map_or("-", |reason| reason.as_str())
    } else {
        "-"
    };
    let value = format!(
        "upstream={upstream_name};path_len={};host_specific={};reason={reason};lb={}",
        decision.route_path_len.unwrap_or_default(),
        decision.route_host_specific.unwrap_or(false),
        decision.backend_lb.unwrap_or("-")
    );
    if let Ok(value) = HeaderValue::from_str(&value) {
        headers.insert(header_name, value);
    }
}

pub(crate) struct ResponseProcessingInput<'a> {
    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    pub(crate) metrics: &'a crate::Metrics,
    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    pub(crate) plugin_plan: &'a CompiledPluginPlan,
    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    pub(crate) plugin_request: Option<PluginRequestView<'a>>,
    pub(crate) status: StatusCode,
    pub(crate) upstream_headers: &'a HeaderMap,
    pub(crate) body_mode: ResponseBodyMode,
    pub(crate) constraints: ResponseProtocolConstraints,
    #[cfg(feature = "response-compression")]
    pub(crate) request_method: &'a str,
    #[cfg(feature = "response-compression")]
    pub(crate) request_headers: Option<&'a HeaderMap>,
    #[cfg(feature = "response-cache")]
    pub(crate) cache_fill_enabled: bool,
    #[cfg(feature = "response-cache")]
    pub(crate) cache_representation: Option<&'a str>,
    #[cfg(feature = "response-cache")]
    pub(crate) now: SystemTime,
}

#[cfg(feature = "response-cache")]
pub(crate) struct CacheLookupProcessingInput<'a> {
    pub(crate) metrics: &'a crate::Metrics,
    pub(crate) plugin_plan: &'a CompiledPluginPlan,
    pub(crate) plugin_request: PluginRequestView<'a>,
    pub(crate) headers: &'a HeaderMap,
    pub(crate) is_upgrade: bool,
    pub(crate) is_tunnel: bool,
}

#[cfg(feature = "response-cache")]
pub(crate) fn process_cache_lookup(
    input: CacheLookupProcessingInput<'_>,
) -> Result<ResponseCacheRepresentation, ResponseCacheBypassReason> {
    let mut decision = Err(ResponseCacheBypassReason::Disabled);
    let _ = execute_cache_plugins(
        input.plugin_plan,
        PluginPhase::CacheLookup,
        PluginCacheView {
            request: input.plugin_request,
            response: None,
            representation: None,
        },
        |observation| {
            input
                .metrics
                .plugin_observations()
                .record_execution(observation);
        },
        |plugin, _| match plugin {
            CompiledCachePlugin::ResponseCache(cache) => {
                decision = cache.request_eligibility(
                    input.plugin_request,
                    input.headers,
                    input.is_upgrade,
                    input.is_tunnel,
                );
                if decision.is_ok() {
                    CachePluginDecision::Continue
                } else {
                    CachePluginDecision::Bypass
                }
            }
        },
    );
    decision
}

/// Applies response-head policy in canonical normalization, cache, compression order.
pub(crate) fn process_response(input: ResponseProcessingInput<'_>) -> ResponseProcessingResult {
    let normalized = normalize_upstream_response(ResponseNormalizationInput {
        upstream: UpstreamResponseView {
            status: input.status,
            headers: input.upstream_headers,
        },
        body_mode: input.body_mode,
        constraints: input.constraints,
    });
    let mut headers = normalized.headers;
    let body_forwarding_enabled = matches!(normalized.emission.body, ResponseBodyPolicy::Forward);
    let emit_end_stream_on_headers = normalized.emission.emit_end_stream_on_headers;

    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    if input.plugin_plan.execution_class() == RouteExecutionClass::Passthrough
        || (input.plugin_plan.cache_policy().is_empty()
            && input.plugin_plan.response_policy().is_empty())
    {
        return ResponseProcessingResult {
            headers,
            body_forwarding_enabled,
            emit_end_stream_on_headers,
            #[cfg(feature = "response-compression")]
            compression: disabled_compression_evaluation(),
            #[cfg(feature = "response-cache")]
            cache: CachePluginFillDecision::Disabled,
        };
    }

    #[cfg(feature = "response-cache")]
    let mut cache = CachePluginFillDecision::Disabled;
    #[cfg(feature = "response-compression")]
    let mut compression = disabled_compression_evaluation();

    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    let Some(plugin_request) = input.plugin_request else {
        return ResponseProcessingResult {
            headers,
            body_forwarding_enabled,
            emit_end_stream_on_headers,
            #[cfg(feature = "response-compression")]
            compression,
            #[cfg(feature = "response-cache")]
            cache,
        };
    };

    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    let declared_content_length = headers
        .get(http::header::CONTENT_LENGTH)
        .and_then(|value| value.to_str().ok())
        .and_then(|value| value.parse().ok());
    #[cfg(any(feature = "response-cache", feature = "response-compression"))]
    {
        let response_header = |name: &str| headers.get(name).map(http::HeaderValue::as_bytes);
        let plugin_response = PluginResponseMetadataView {
            status: input.status,
            headers: Some(&response_header),
            declared_content_length,
            body_allowed: matches!(normalized.emission.body, ResponseBodyPolicy::Forward),
        };

        #[cfg(feature = "response-cache")]
        if !input.plugin_plan.cache_policy().is_empty() {
            let _ = execute_cache_plugins(
                input.plugin_plan,
                PluginPhase::CacheFill,
                PluginCacheView {
                    request: plugin_request,
                    response: Some(plugin_response),
                    representation: input.cache_representation,
                },
                |observation| {
                    input
                        .metrics
                        .plugin_observations()
                        .record_execution(observation);
                },
                |plugin, _| match plugin {
                    CompiledCachePlugin::ResponseCache(policy) => {
                        cache = policy.fill_decision(
                            input.status,
                            &headers,
                            input.cache_fill_enabled,
                            input.now,
                        );
                        if matches!(cache, CachePluginFillDecision::Store { .. }) {
                            CachePluginDecision::Continue
                        } else {
                            CachePluginDecision::Bypass
                        }
                    }
                },
            );
        }

        #[cfg(feature = "response-compression")]
        if !input.plugin_plan.response_policy().is_empty()
            && let Some(request_headers) = input.request_headers
        {
            let compression_content_length = headers
                .get(http::header::CONTENT_LENGTH)
                .or_else(|| input.upstream_headers.get(http::header::CONTENT_LENGTH))
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<usize>().ok());
            let _ = execute_response_plugins(
                input.plugin_plan,
                PluginResponseView {
                    request: plugin_request,
                    response: plugin_response,
                },
                |observation| {
                    input
                        .metrics
                        .plugin_observations()
                        .record_execution(observation);
                },
                |plugin, _| match plugin {
                    CompiledResponsePlugin::ResponseCompression(policy) => {
                        compression = policy.evaluate_with_content_length(
                            input.request_method,
                            request_headers,
                            input.status,
                            &headers,
                            compression_content_length,
                        );
                        if matches!(
                            compression.action,
                            impulse_observability::ResponseCompressionAction::Gzip
                        ) {
                            ResponsePluginDecision::Continue
                        } else {
                            ResponsePluginDecision::Bypass
                        }
                    }
                },
            );
        }
    }
    #[cfg(feature = "response-compression")]
    if let Some(policy) = input.plugin_plan.response_compression() {
        policy.apply_negotiation_headers(&mut headers, compression);
    }

    ResponseProcessingResult {
        headers,
        body_forwarding_enabled,
        emit_end_stream_on_headers,
        #[cfg(feature = "response-compression")]
        compression,
        #[cfg(feature = "response-cache")]
        cache,
    }
}

#[cfg(test)]
mod tests {
    use http::{HeaderMap, HeaderValue, StatusCode};

    use impulse_bridge::response::{
        ResponseBodyMode, ResponseNormalizationProtocol, ResponseProtocolConstraints,
    };

    use super::{
        ResponseProcessingInput, RouteDecisionHeader, apply_route_decision_header, process_response,
    };

    #[test]
    fn route_decision_header_preserves_protected_headers() {
        for header_name in ["content-length", "transfer-encoding", "connection", "host"] {
            let mut headers = HeaderMap::new();
            headers.insert(header_name, HeaderValue::from_static("original"));

            apply_route_decision_header(
                &mut headers,
                RouteDecisionHeader {
                    enabled: true,
                    expose_header: true,
                    header_name,
                    include_reason: false,
                    upstream_name: Some("selected"),
                    route_path_len: Some(4),
                    route_host_specific: Some(false),
                    route_reason: None,
                    backend_lb: Some("round-robin"),
                },
            );

            assert_eq!(
                headers.get(header_name),
                Some(&HeaderValue::from_static("original"))
            );
        }
    }

    #[test]
    fn response_processing_preserves_declared_length_across_protocols() {
        let metrics = impulse_observability::Metrics::default();
        let plugin_plan = impulse_plugins::CompiledPluginPlan::default();
        let upstream_headers =
            HeaderMap::from_iter([(http::header::CONTENT_LENGTH, HeaderValue::from_static("9"))]);

        for protocol in [
            ResponseNormalizationProtocol::Http1,
            ResponseNormalizationProtocol::Http2,
            ResponseNormalizationProtocol::Http3,
        ] {
            let processed = process_response(ResponseProcessingInput {
                #[cfg(any(feature = "response-cache", feature = "response-compression"))]
                metrics: &metrics,
                #[cfg(any(feature = "response-cache", feature = "response-compression"))]
                plugin_plan: &plugin_plan,
                #[cfg(any(feature = "response-cache", feature = "response-compression"))]
                plugin_request: None,
                status: StatusCode::OK,
                upstream_headers: &upstream_headers,
                body_mode: ResponseBodyMode::Normal,
                constraints: ResponseProtocolConstraints {
                    protocol,
                    preserve_upgrade: false,
                },
                #[cfg(feature = "response-compression")]
                request_method: "GET",
                #[cfg(feature = "response-compression")]
                request_headers: None,
                #[cfg(feature = "response-cache")]
                cache_fill_enabled: false,
                #[cfg(feature = "response-cache")]
                cache_representation: None,
                #[cfg(feature = "response-cache")]
                now: std::time::SystemTime::UNIX_EPOCH,
            });

            let declared_content_length = processed
                .headers
                .get(http::header::CONTENT_LENGTH)
                .and_then(|value| value.to_str().ok())
                .and_then(|value| value.parse::<usize>().ok());
            assert_eq!(declared_content_length, Some(9), "protocol {protocol:?}");
        }
    }
}

#[cfg(feature = "response-compression")]
const fn disabled_compression_evaluation() -> ResponseCompressionEvaluation {
    ResponseCompressionEvaluation {
        action: ResponseCompressionAction::Bypass(ResponseCompressionBypassReason::Disabled),
        vary_accept_encoding: false,
    }
}
