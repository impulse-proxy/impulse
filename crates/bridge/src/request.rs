//! Application-owned upstream request header policy.

use std::{convert::Infallible, net::SocketAddr};

use http::{HeaderName, HeaderValue};
pub use impulse_contracts::HeaderMutationRef as RequestHeaderMutationRef;
use impulse_contracts::{RequestId, SpanId, TraceId};
use impulse_errors::BridgeError;

use crate::{
    ForwardingPolicyInput, HostPolicyInput, UpstreamTargetInput,
    forwarded::{ForwardedHeaderChains, build_forwarded_header_values},
    headers::{should_strip_proxy_header, should_strip_request_transport_header},
    host::resolve_upstream_host_value,
};

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestTraceContext<'a> {
    pub request_id: RequestId,
    pub traceparent: Option<&'a str>,
    pub trace_id: Option<TraceId>,
    pub span_id: Option<SpanId>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct RequestForwardedContext {
    pub client_addr: SocketAddr,
}

#[derive(Clone, Copy, Debug)]
pub struct RequestBuildPolicies<'a> {
    pub host_policy: HostPolicyInput<'a>,
    pub forwarded_header_policy: ForwardingPolicyInput,
}

#[derive(Debug)]
pub struct RequestBuildTarget<'a> {
    pub endpoint: UpstreamTargetInput<'a>,
    pub policies: RequestBuildPolicies<'a>,
}

#[derive(Debug)]
pub struct RequestPolicyHeaderInput<'a> {
    pub target: RequestBuildTarget<'a>,
    pub authority: Option<&'a str>,
    pub headers: &'a http::HeaderMap,
    pub policy_header_mutations: &'a [RequestHeaderMutationRef<'a>],
    pub trace: RequestTraceContext<'a>,
    pub forwarded: RequestForwardedContext,
    pub include_host_header: bool,
    pub preserve_upgrade: bool,
}

pub type RequestPolicyHeaderMutationOverlay =
    smallvec::SmallVec<[(HeaderName, Option<HeaderValue>); 11]>;

#[derive(Debug)]
pub enum RequestPolicyHeaderMutationError<E> {
    Policy(BridgeError),
    Apply(E),
}

impl<E> From<BridgeError> for RequestPolicyHeaderMutationError<E> {
    fn from(error: BridgeError) -> Self {
        Self::Policy(error)
    }
}

pub fn request_policy_header_mutations(
    input: RequestPolicyHeaderInput<'_>,
) -> Result<RequestPolicyHeaderMutationOverlay, BridgeError> {
    let mut overlay = RequestPolicyHeaderMutationOverlay::new();
    match apply_request_policy_header_mutations_with_transport_sanitization(
        input,
        true,
        |name, value| {
            overlay.push((name, value));
            Ok::<_, Infallible>(())
        },
    ) {
        Ok(()) => Ok(overlay),
        Err(RequestPolicyHeaderMutationError::Policy(error)) => Err(error),
        Err(RequestPolicyHeaderMutationError::Apply(never)) => match never {},
    }
}

pub fn apply_request_policy_header_mutations<E>(
    input: RequestPolicyHeaderInput<'_>,
    apply: impl FnMut(HeaderName, Option<HeaderValue>) -> Result<(), E>,
) -> Result<(), RequestPolicyHeaderMutationError<E>> {
    apply_request_policy_header_mutations_with_transport_sanitization(input, false, apply)
}

fn apply_request_policy_header_mutations_with_transport_sanitization<E>(
    input: RequestPolicyHeaderInput<'_>,
    sanitize_transport_headers: bool,
    mut apply: impl FnMut(HeaderName, Option<HeaderValue>) -> Result<(), E>,
) -> Result<(), RequestPolicyHeaderMutationError<E>> {
    let RequestPolicyHeaderInput {
        target,
        authority,
        headers,
        policy_header_mutations,
        trace,
        forwarded,
        include_host_header,
        preserve_upgrade,
    } = input;
    let RequestBuildTarget { endpoint, policies } = target;
    let mut host_from_headers = None;
    let mut forwarded_from_headers = smallvec::SmallVec::<[&[u8]; 4]>::new();
    let mut x_forwarded_for_from_headers = smallvec::SmallVec::<[&[u8]; 4]>::new();
    let mut x_forwarded_proto_from_headers = smallvec::SmallVec::<[&[u8]; 4]>::new();
    let mut x_forwarded_host_from_headers = smallvec::SmallVec::<[&[u8]; 4]>::new();

    for (header_name, header_value) in headers {
        if sanitize_transport_headers
            && should_strip_request_transport_header(header_name, headers, preserve_upgrade)
        {
            continue;
        }
        let name = header_name.as_str().as_bytes();
        if policy_header_mutations
            .iter()
            .any(|mutation| mutation.name.eq_ignore_ascii_case(name))
        {
            continue;
        }
        let value = header_value.as_bytes();
        if name.eq_ignore_ascii_case(b"forwarded") {
            forwarded_from_headers.push(value);
        } else if name.eq_ignore_ascii_case(b"x-forwarded-for") {
            x_forwarded_for_from_headers.push(value);
        } else if name.eq_ignore_ascii_case(b"x-forwarded-proto") {
            x_forwarded_proto_from_headers.push(value);
        } else if name.eq_ignore_ascii_case(b"x-forwarded-host") {
            x_forwarded_host_from_headers.push(value);
        } else if name.eq_ignore_ascii_case(b"host") {
            host_from_headers = std::str::from_utf8(value).ok();
        }
    }

    let host_value =
        resolve_upstream_host_value(endpoint, policies.host_policy, authority, host_from_headers)?;
    let forwarded_values = build_forwarded_header_values(
        policies.forwarded_header_policy,
        ForwardedHeaderChains {
            forwarded: &forwarded_from_headers,
            x_forwarded_for: &x_forwarded_for_from_headers,
            x_forwarded_proto: &x_forwarded_proto_from_headers,
            x_forwarded_host: &x_forwarded_host_from_headers,
        },
        forwarded.client_addr.ip(),
        host_value,
    )?;

    for mutation in policy_header_mutations {
        let header_name =
            HeaderName::from_bytes(mutation.name).map_err(|_| BridgeError::InvalidHeader)?;
        if (sanitize_transport_headers && should_strip_proxy_header(&header_name, preserve_upgrade))
            || header_name == http::header::HOST
        {
            continue;
        }
        let header_value = mutation
            .value
            .map(HeaderValue::from_bytes)
            .transpose()
            .map_err(|_| BridgeError::InvalidHeader)?;
        apply(header_name, header_value).map_err(RequestPolicyHeaderMutationError::Apply)?;
    }

    apply(
        http::header::HOST,
        include_host_header
            .then_some(HeaderValue::from_str(host_value))
            .transpose()
            .map_err(|_| BridgeError::InvalidHeader)?,
    )
    .map_err(RequestPolicyHeaderMutationError::Apply)?;

    let effective_header_present = |name: &HeaderName| {
        policy_header_mutations
            .iter()
            .rev()
            .find(|mutation| mutation.name.eq_ignore_ascii_case(name.as_str().as_bytes()))
            .map_or_else(
                || {
                    headers.contains_key(name)
                        && (!sanitize_transport_headers
                            || !should_strip_request_transport_header(
                                name,
                                headers,
                                preserve_upgrade,
                            ))
                },
                |mutation| mutation.value.is_some(),
            )
    };
    let request_id_header = HeaderName::from_static("x-request-id");
    if !effective_header_present(&request_id_header) {
        let mut request_id = itoa::Buffer::new();
        apply(
            request_id_header,
            Some(
                HeaderValue::from_str(request_id.format(trace.request_id))
                    .map_err(|_| BridgeError::InvalidHeader)?,
            ),
        )
        .map_err(RequestPolicyHeaderMutationError::Apply)?;
    }

    let traceparent_header = HeaderName::from_static("traceparent");
    if !effective_header_present(&traceparent_header) {
        let traceparent = if let Some(traceparent) = trace.traceparent {
            Some(HeaderValue::from_str(traceparent).map_err(|_| BridgeError::InvalidHeader)?)
        } else if let Some((trace_id, span_id)) = trace.trace_id.zip(trace.span_id) {
            let mut encoded = [0; 55];
            encoded[..3].copy_from_slice(b"00-");
            encoded[3..35].copy_from_slice(trace_id.as_str().as_bytes());
            encoded[35] = b'-';
            encoded[36..52].copy_from_slice(span_id.as_str().as_bytes());
            encoded[52..].copy_from_slice(b"-01");
            Some(HeaderValue::from_bytes(&encoded).map_err(|_| BridgeError::InvalidHeader)?)
        } else {
            None
        };
        if let Some(traceparent) = traceparent {
            apply(traceparent_header, Some(traceparent))
                .map_err(RequestPolicyHeaderMutationError::Apply)?;
        }
    }

    apply(
        HeaderName::from_static("forwarded"),
        forwarded_values.forwarded,
    )
    .map_err(RequestPolicyHeaderMutationError::Apply)?;
    apply(
        HeaderName::from_static("x-forwarded-for"),
        forwarded_values.x_forwarded_for,
    )
    .map_err(RequestPolicyHeaderMutationError::Apply)?;
    apply(
        HeaderName::from_static("x-forwarded-proto"),
        forwarded_values.x_forwarded_proto,
    )
    .map_err(RequestPolicyHeaderMutationError::Apply)?;
    apply(
        HeaderName::from_static("x-forwarded-host"),
        forwarded_values.x_forwarded_host,
    )
    .map_err(RequestPolicyHeaderMutationError::Apply)?;

    Ok(())
}
