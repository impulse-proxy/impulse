use std::{borrow::Cow, net::SocketAddr};

use impulse_contracts::{RateLimitedDecision, RequestDecision};

const MAX_REQUEST_DERIVED_IDENTITY_BYTES: usize = 256;

pub type ScopedRateLimitHeaderLookup<'a> = dyn Fn(&str) -> Option<&'a str> + Sync + 'a;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RequestKeySpec {
    Path,
    Authority,
    Method,
    Cid,
    StickyCid,
    PeerIp,
    ClientIp,
    BearerToken,
    Header(String),
    Cookie(String),
    Query(String),
}

#[derive(Clone, Copy)]
pub struct ScopedRateLimitIdentity<'a> {
    pub route: Option<&'a str>,
    pub method: &'a str,
    pub path: &'a str,
    pub authority: Option<&'a str>,
    pub cid_key: Option<&'a str>,
    pub client_addr: Option<SocketAddr>,
    pub header_lookup: Option<&'a ScopedRateLimitHeaderLookup<'a>>,
}

impl<'a> ScopedRateLimitIdentity<'a> {
    #[must_use]
    pub fn new(
        route: Option<&'a str>,
        method: &'a str,
        path: &'a str,
        authority: Option<&'a str>,
        cid_key: Option<&'a str>,
        client_addr: Option<SocketAddr>,
        header_lookup: Option<&'a ScopedRateLimitHeaderLookup<'a>>,
    ) -> Self {
        Self {
            route,
            method,
            path,
            authority,
            cid_key,
            client_addr,
            header_lookup,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedRateLimitKeyExtraction<'a> {
    Found(Cow<'a, str>),
    Missing,
    Invalid,
}

#[must_use]
pub fn extract_scoped_rate_limit_key<'a>(
    spec: &RequestKeySpec,
    context: &ScopedRateLimitIdentity<'a>,
) -> ScopedRateLimitKeyExtraction<'a> {
    match spec {
        RequestKeySpec::Path => bounded(path_without_query(context.path)),
        RequestKeySpec::Authority => optional_bounded(context.authority),
        RequestKeySpec::Method => {
            let method = context.method.trim();
            if method.is_empty() {
                ScopedRateLimitKeyExtraction::Missing
            } else {
                ScopedRateLimitKeyExtraction::Found(Cow::Owned(method.to_ascii_uppercase()))
            }
        }
        RequestKeySpec::Cid | RequestKeySpec::StickyCid => optional_bounded(context.cid_key),
        RequestKeySpec::PeerIp | RequestKeySpec::ClientIp => context
            .client_addr
            .map(|address| {
                ScopedRateLimitKeyExtraction::Found(Cow::Owned(address.ip().to_string()))
            })
            .unwrap_or(ScopedRateLimitKeyExtraction::Missing),
        RequestKeySpec::BearerToken => bearer_token(context.header_lookup),
        RequestKeySpec::Header(name) => header_value(name, context.header_lookup),
        RequestKeySpec::Cookie(name) => cookie_value(name, context.header_lookup),
        RequestKeySpec::Query(name) => query_value(context.path, name),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ScopedRateLimitEvaluation {
    Admit,
    Deny {
        rule_name: String,
        retry_after_seconds: u32,
    },
}

#[must_use]
pub fn evaluate_scoped_rate_limit(
    route: &str,
    evaluation: ScopedRateLimitEvaluation,
) -> RequestDecision {
    match evaluation {
        ScopedRateLimitEvaluation::Admit => RequestDecision::AdmitReady,
        ScopedRateLimitEvaluation::Deny {
            rule_name,
            retry_after_seconds,
        } => RequestDecision::RateLimited(RateLimitedDecision {
            rule_name,
            route: route.to_string(),
            status: http::StatusCode::TOO_MANY_REQUESTS,
            body: b"request rate limited\n",
            retry_after_seconds: retry_after_seconds.max(1),
        }),
    }
}

fn path_without_query(path: &str) -> &str {
    path.split_once('?').map_or(path, |(value, _)| value)
}

fn optional_bounded<'a>(value: Option<&'a str>) -> ScopedRateLimitKeyExtraction<'a> {
    value.map_or(ScopedRateLimitKeyExtraction::Missing, bounded)
}

fn bearer_token<'a>(
    lookup: Option<&ScopedRateLimitHeaderLookup<'a>>,
) -> ScopedRateLimitKeyExtraction<'a> {
    let Some(raw) = lookup.and_then(|lookup| lookup(http::header::AUTHORIZATION.as_str())) else {
        return ScopedRateLimitKeyExtraction::Missing;
    };
    let raw = raw.trim();
    let Some(split) = raw.find(char::is_whitespace) else {
        return ScopedRateLimitKeyExtraction::Invalid;
    };
    let (scheme, value) = raw.split_at(split);
    if !scheme.eq_ignore_ascii_case("bearer") {
        return ScopedRateLimitKeyExtraction::Invalid;
    }
    let value = value.trim_start();
    if value.is_empty() {
        ScopedRateLimitKeyExtraction::Invalid
    } else {
        bounded(value)
    }
}

fn header_value<'a>(
    name: &str,
    lookup: Option<&ScopedRateLimitHeaderLookup<'a>>,
) -> ScopedRateLimitKeyExtraction<'a> {
    lookup
        .and_then(|lookup| lookup(name))
        .map_or(ScopedRateLimitKeyExtraction::Missing, bounded)
}

fn cookie_value<'a>(
    cookie_name: &str,
    lookup: Option<&ScopedRateLimitHeaderLookup<'a>>,
) -> ScopedRateLimitKeyExtraction<'a> {
    let Some(cookies) = lookup.and_then(|lookup| lookup(http::header::COOKIE.as_str())) else {
        return ScopedRateLimitKeyExtraction::Missing;
    };
    cookies
        .split(';')
        .filter_map(|pair| pair.trim().split_once('='))
        .find(|(name, _)| name.trim() == cookie_name)
        .map_or(ScopedRateLimitKeyExtraction::Missing, |(_, value)| {
            bounded(value)
        })
}

fn query_value(path: &str, parameter: &str) -> ScopedRateLimitKeyExtraction<'static> {
    match crate::query::extract_query_value(path, parameter) {
        Ok(Some(value)) => bounded_owned(value),
        Ok(None) => ScopedRateLimitKeyExtraction::Missing,
        Err(_) => ScopedRateLimitKeyExtraction::Invalid,
    }
}

fn bounded(value: &str) -> ScopedRateLimitKeyExtraction<'_> {
    let value = value.trim();
    if value.is_empty() {
        ScopedRateLimitKeyExtraction::Missing
    } else if value.len() > MAX_REQUEST_DERIVED_IDENTITY_BYTES {
        ScopedRateLimitKeyExtraction::Invalid
    } else {
        ScopedRateLimitKeyExtraction::Found(Cow::Borrowed(value))
    }
}

fn bounded_owned(mut value: String) -> ScopedRateLimitKeyExtraction<'static> {
    let start = value.len() - value.trim_start().len();
    let end = value.trim_end().len();
    if start >= end {
        ScopedRateLimitKeyExtraction::Missing
    } else if end - start > MAX_REQUEST_DERIVED_IDENTITY_BYTES {
        ScopedRateLimitKeyExtraction::Invalid
    } else {
        value.drain(end..);
        value.drain(..start);
        ScopedRateLimitKeyExtraction::Found(Cow::Owned(value))
    }
}

#[cfg(test)]
mod tests {
    use std::borrow::Cow;

    use super::{
        RequestKeySpec, ScopedRateLimitIdentity, ScopedRateLimitKeyExtraction,
        extract_scoped_rate_limit_key,
    };

    #[test]
    fn request_key_extraction_borrows_unchanged_values_and_owns_transformed_values() {
        let context = ScopedRateLimitIdentity::new(
            None,
            "get",
            " /v1?tenant=acme+inc ",
            None,
            None,
            None,
            None,
        );

        assert!(matches!(
            extract_scoped_rate_limit_key(&RequestKeySpec::Path, &context),
            ScopedRateLimitKeyExtraction::Found(Cow::Borrowed("/v1"))
        ));
        assert!(matches!(
            extract_scoped_rate_limit_key(&RequestKeySpec::Method, &context),
            ScopedRateLimitKeyExtraction::Found(Cow::Owned(value)) if value == "GET"
        ));
        assert!(matches!(
            extract_scoped_rate_limit_key(&RequestKeySpec::Query("tenant".to_string()), &context),
            ScopedRateLimitKeyExtraction::Found(Cow::Owned(value)) if value == "acme inc"
        ));
    }

    #[test]
    fn cookie_and_query_selectors_distinguish_names_by_case() {
        let lookup = |name: &str| (name == "cookie").then_some("Session=upper; session=lower");
        let context = ScopedRateLimitIdentity::new(
            None,
            "GET",
            "/api?Tenant=upper&tenant=lower",
            None,
            None,
            None,
            Some(&lookup),
        );
        for (spec, expected) in [
            (RequestKeySpec::Cookie("Session".to_string()), "upper"),
            (RequestKeySpec::Cookie("session".to_string()), "lower"),
            (RequestKeySpec::Query("Tenant".to_string()), "upper"),
            (RequestKeySpec::Query("tenant".to_string()), "lower"),
        ] {
            assert_eq!(
                extract_scoped_rate_limit_key(&spec, &context),
                ScopedRateLimitKeyExtraction::Found(Cow::Borrowed(expected))
            );
        }
        for spec in [
            RequestKeySpec::Cookie("SESSION".to_string()),
            RequestKeySpec::Query("TENANT".to_string()),
        ] {
            assert_eq!(
                extract_scoped_rate_limit_key(&spec, &context),
                ScopedRateLimitKeyExtraction::Missing
            );
        }
    }
}
