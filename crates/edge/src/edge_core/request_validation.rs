use std::borrow::Cow;

use impulse_contracts::RequestHeadView;

use crate::{
    resilience::runtime::RuntimeResilience,
    routing::util::{canonical_request_target_cow, request_path_is_ambiguous},
};

pub(crate) type RequestValidationError = (http::StatusCode, &'static [u8], bool);

#[derive(Debug)]
pub(crate) struct RequestValidationResult<'a> {
    pub(crate) method: Cow<'a, str>,
    pub(crate) path: Cow<'a, str>,
    route_path_len: usize,
    pub(crate) authority: Option<String>,
    pub(crate) content_length: Option<usize>,
    pub(crate) websocket_tunnel: bool,
}

impl RequestValidationResult<'_> {
    pub(crate) fn route_path(&self) -> &str {
        &self.path[..self.route_path_len]
    }

    pub(crate) fn head(&self) -> RequestHeadView<'_> {
        RequestHeadView::new(&self.method, &self.path, self.authority.as_deref())
    }
}

pub(crate) struct RequestPartErrors {
    pub(crate) invalid_method: &'static [u8],
    pub(crate) invalid_path: &'static [u8],
    pub(crate) invalid_authority: &'static [u8],
    pub(crate) invalid_host: &'static [u8],
    pub(crate) authority_mismatch: &'static [u8],
    pub(crate) connect_path_not_allowed: &'static [u8],
    pub(crate) connect_authority_required: &'static [u8],
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct NormalizedAuthority {
    original: String,
    host: String,
    port: Option<u16>,
}

pub(crate) fn validate_http_request_parts<'a>(
    method: &'a http::Method,
    uri: &'a http::Uri,
    headers: &http::HeaderMap,
    resilience: &RuntimeResilience,
) -> Result<RequestValidationResult<'a>, RequestValidationError> {
    let header_count = headers.len().saturating_add(2);
    if header_count > resilience.max_headers_count {
        return Err((
            http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
            b"too many request headers\n",
            false,
        ));
    }

    if headers.get_all(http::header::HOST).iter().count() > 1 {
        return Err((
            http::StatusCode::BAD_REQUEST,
            b"duplicate host header\n",
            false,
        ));
    }

    let mut header_bytes = method.as_str().len() + uri.path().len();
    let authority = uri.authority().map(|value| value.as_str().to_owned());
    let host = headers
        .get(http::header::HOST)
        .map(|value| {
            value.to_str().map(str::to_owned).map_err(|_| {
                (
                    http::StatusCode::BAD_REQUEST,
                    b"invalid host header\n" as &'static [u8],
                    false,
                )
            })
        })
        .transpose()?;

    if let Some(authority_value) = authority.as_deref() {
        header_bytes = header_bytes.saturating_add(authority_value.len());
    }
    if let Some(host_value) = host.as_deref() {
        header_bytes =
            header_bytes.saturating_add(http::header::HOST.as_str().len() + host_value.len());
    }
    for (name, value) in headers {
        header_bytes = header_bytes.saturating_add(name.as_str().len() + value.as_bytes().len());
        if header_bytes > resilience.max_headers_bytes {
            return Err((
                http::StatusCode::REQUEST_HEADER_FIELDS_TOO_LARGE,
                b"request headers exceed size limit\n",
                false,
            ));
        }
    }

    let path = uri.path_and_query().map_or("/", |value| value.as_str());
    let content_length = parse_content_length_values(
        headers
            .get_all(http::header::CONTENT_LENGTH)
            .iter()
            .map(http::HeaderValue::as_bytes),
    )?;
    let websocket_tunnel = method == http::Method::GET
        && headers
            .get(http::header::UPGRADE)
            .and_then(|value| value.to_str().ok())
            .is_some_and(|value| value.eq_ignore_ascii_case("websocket"))
        && headers
            .get_all(http::header::CONNECTION)
            .iter()
            .filter_map(|value| value.to_str().ok())
            .any(|value| {
                value
                    .split(',')
                    .any(|token| token.trim().eq_ignore_ascii_case("upgrade"))
            });

    validate_request_parts(
        Cow::Borrowed(method.as_str()),
        uri.scheme_str().map(str::to_owned),
        Cow::Borrowed(path),
        authority,
        host,
        content_length,
        websocket_tunnel,
        resilience,
        RequestPartErrors {
            invalid_method: b"invalid method header\n",
            invalid_path: b"invalid path header\n",
            invalid_authority: b"invalid authority\n",
            invalid_host: b"invalid host header\n",
            authority_mismatch: b"authority and host headers must match\n",
            connect_path_not_allowed: b"invalid CONNECT path\n",
            connect_authority_required: b"CONNECT requires authority host:port\n",
        },
    )
}

fn parse_authority_value(value: &str) -> Option<NormalizedAuthority> {
    let trimmed = value.trim();
    if trimmed.is_empty()
        || trimmed != value
        || trimmed.contains('@')
        || trimmed.chars().any(char::is_whitespace)
    {
        return None;
    }

    let parsed: http::uri::Authority = trimmed.parse().ok()?;
    let host = parsed.host().trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    let host_suffix = trimmed.strip_prefix(parsed.host())?;
    let port = if host_suffix.is_empty() {
        None
    } else {
        let port = host_suffix.strip_prefix(':')?;
        Some(port.parse::<u16>().ok()?)
    };

    Some(NormalizedAuthority {
        original: trimmed.to_string(),
        host,
        port,
    })
}

fn authorities_match_for_scheme(
    authority: &NormalizedAuthority,
    host: &NormalizedAuthority,
    scheme: Option<&str>,
) -> bool {
    authority.host == host.host
        && match (authority.port, host.port) {
            (Some(left), Some(right)) => left == right,
            (None, None) => true,
            (Some(port), None) | (None, Some(port)) => {
                default_port_for_scheme(scheme) == Some(port)
            }
        }
}

fn default_port_for_scheme(scheme: Option<&str>) -> Option<u16> {
    match scheme {
        Some(scheme) if scheme.eq_ignore_ascii_case("http") => Some(80),
        Some(scheme) if scheme.eq_ignore_ascii_case("https") => Some(443),
        _ => None,
    }
}

#[allow(clippy::too_many_arguments)]
pub(crate) fn validate_request_parts<'a>(
    method: Cow<'a, str>,
    scheme: Option<String>,
    path: Cow<'a, str>,
    authority: Option<String>,
    host: Option<String>,
    content_length: Option<usize>,
    websocket_tunnel: bool,
    resilience: &RuntimeResilience,
    errors: RequestPartErrors,
) -> Result<RequestValidationResult<'a>, RequestValidationError> {
    let is_connect = method.eq_ignore_ascii_case("CONNECT");
    if method.trim().is_empty()
        || method
            .as_bytes()
            .iter()
            .any(|byte| byte.is_ascii_whitespace())
    {
        return Err((http::StatusCode::BAD_REQUEST, errors.invalid_method, false));
    }

    if request_path_is_ambiguous(path.as_ref()) {
        return Err((
            http::StatusCode::BAD_REQUEST,
            b"ambiguous request path\n",
            false,
        ));
    }
    let canonical_path = canonical_request_target_cow(path.as_ref());
    let path = match canonical_path {
        Cow::Borrowed(_) => path,
        Cow::Owned(path) => Cow::Owned(path),
    };

    if is_connect {
        if websocket_tunnel {
            if path.is_empty() || !path.starts_with('/') {
                return Err((http::StatusCode::BAD_REQUEST, errors.invalid_path, false));
            }
        } else if !path.is_empty() && path != "/" {
            return Err((
                http::StatusCode::BAD_REQUEST,
                errors.connect_path_not_allowed,
                false,
            ));
        }
    } else if path.is_empty() || !path.starts_with('/') {
        return Err((http::StatusCode::BAD_REQUEST, errors.invalid_path, false));
    }

    let parsed_authority = match authority.as_deref() {
        Some(value) => Some(parse_authority_value(value).ok_or((
            http::StatusCode::BAD_REQUEST,
            errors.invalid_authority,
            false,
        ))?),
        None => None,
    };
    let parsed_host = match host.as_deref() {
        Some(value) => Some(parse_authority_value(value).ok_or((
            http::StatusCode::BAD_REQUEST,
            errors.invalid_host,
            false,
        ))?),
        None => None,
    };

    if resilience.enforce_authority_host_match
        && let (Some(authority_value), Some(host_value)) =
            (parsed_authority.as_ref(), parsed_host.as_ref())
        && !authorities_match_for_scheme(authority_value, host_value, scheme.as_deref())
    {
        return Err((
            http::StatusCode::BAD_REQUEST,
            errors.authority_mismatch,
            false,
        ));
    }

    if !resilience.method_allowed(&method) {
        return Err((
            http::StatusCode::METHOD_NOT_ALLOWED,
            b"request method blocked by policy\n",
            true,
        ));
    }

    if is_connect {
        let connect_authority = parsed_authority.as_ref().or(parsed_host.as_ref()).ok_or((
            http::StatusCode::BAD_REQUEST,
            errors.connect_authority_required,
            false,
        ))?;
        if connect_authority.port.is_none() {
            return Err((
                http::StatusCode::BAD_REQUEST,
                errors.connect_authority_required,
                false,
            ));
        }
        if !resilience.connect_allowed(&connect_authority.original) {
            return Err((
                http::StatusCode::FORBIDDEN,
                b"CONNECT target denied by policy\n",
                true,
            ));
        }
    }

    if (!is_connect || websocket_tunnel) && resilience.path_denied(&path) {
        return Err((
            http::StatusCode::FORBIDDEN,
            b"request path blocked by policy\n",
            true,
        ));
    }

    let route_path_len = path
        .split_once('?')
        .map_or(path.len(), |(path, _)| path.len());
    Ok(RequestValidationResult {
        method,
        path,
        route_path_len,
        authority: authority.or(host),
        content_length,
        websocket_tunnel,
    })
}

pub(crate) fn parse_content_length_values<'a>(
    values: impl IntoIterator<Item = &'a [u8]>,
) -> Result<Option<usize>, RequestValidationError> {
    let mut content_length = None;
    for raw in values {
        let value = std::str::from_utf8(raw).ok().map(str::trim);
        let parsed = value
            .filter(|value| !value.is_empty() && value.as_bytes().iter().all(u8::is_ascii_digit))
            .and_then(|value| value.parse::<usize>().ok())
            .ok_or((
                http::StatusCode::BAD_REQUEST,
                b"invalid content-length header\n" as &'static [u8],
                false,
            ))?;
        match content_length {
            None => content_length = Some(parsed),
            Some(existing) if existing == parsed => {}
            Some(_) => {
                return Err((
                    http::StatusCode::BAD_REQUEST,
                    b"conflicting content-length header\n",
                    false,
                ));
            }
        }
    }
    Ok(content_length)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn resilience() -> RuntimeResilience {
        RuntimeResilience::from_config(&impulse_config::config::Resilience::default(), 1024)
    }

    #[test]
    fn rejects_duplicate_host_fields_before_request_normalization() {
        let mut headers = http::HeaderMap::new();
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("api.example.com"),
        );
        headers.append(
            http::header::HOST,
            http::HeaderValue::from_static("attacker.example.com"),
        );
        let resilience = crate::resilience::runtime::RuntimeResilience::from_config(
            &impulse_config::config::Resilience::default(),
            1024,
        );

        let error = validate_http_request_parts(
            &http::Method::GET,
            &"/resource".parse::<http::Uri>().expect("request URI"),
            &headers,
            &resilience,
        )
        .expect_err("duplicate Host fields are ambiguous and must be rejected");

        assert_eq!(error.0, http::StatusCode::BAD_REQUEST);
        assert_eq!(error.1, b"duplicate host header\n");
        assert!(!error.2);
    }

    #[test]
    fn validated_route_path_is_canonical_and_excludes_query() {
        let method = http::Method::GET;
        let uri = "/%61dmin?next=%2F"
            .parse::<http::Uri>()
            .expect("request URI");
        let validated =
            validate_http_request_parts(&method, &uri, &http::HeaderMap::new(), &resilience())
                .expect("unreserved escape should be accepted");

        assert_eq!(validated.path, "/admin?next=%2F");
        assert_eq!(validated.route_path(), "/admin");
    }

    #[test]
    fn validation_still_rejects_ambiguous_paths() {
        let method = http::Method::GET;
        for path in ["/a/../admin", "//admin", "/admin%2Fsettings"] {
            let uri = path.parse::<http::Uri>().expect("request URI");
            assert_eq!(
                validate_http_request_parts(&method, &uri, &http::HeaderMap::new(), &resilience(),)
                    .expect_err("ambiguous paths must remain rejected")
                    .0,
                http::StatusCode::BAD_REQUEST,
                "path: {path}"
            );
        }
    }
}
