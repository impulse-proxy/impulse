use std::sync::Arc;

use hyper::http::{Method, StatusCode, Version};
use impulse_contracts::response_status_forbids_body;
use impulse_errors::{ProxyError, RequestFailure};
use impulse_observability::Metrics;
use pingora_core::{
    Error, InternalError, Result,
    connectors::http::{Connector as HttpConnector, v2::Connector},
    protocols::http::{client::HttpSession as PingoraHttpSession, v2::client::Http2Session},
    upstreams::peer::{ALPN, HttpPeer},
};
use pingora_http::RequestHeader;
use tokio::sync::{RwLock, mpsc};

use crate::{
    PingoraUpstreamConnectionIdentity, UpstreamProtocol,
    exchange::{
        UpstreamBodyWake, UpstreamExchangeLifecycle, send_upstream_body_frame,
        upstream_response_body_channel, wake_upstream_body_consumer,
    },
    http3::{
        UpstreamBody, UpstreamBodyFrame, UpstreamExchangeResponse, UpstreamRequestHead,
        UpstreamResponseHead,
    },
    pingora_failure::classify_pingora_h2_error,
};

pub(crate) fn translate_pingora_h2_request_header(
    head: &UpstreamRequestHead,
) -> Result<Box<RequestHeader>> {
    let target = head.uri.to_string();
    let mut translated = RequestHeader::build_no_case(
        head.method.clone(),
        target.as_bytes(),
        Some(head.headers.len()),
    )?;
    translated.set_version(Version::HTTP_2);
    for (name, value) in &head.headers {
        translated.append_header(name.clone(), value.clone())?;
    }
    Ok(Box::new(translated))
}

pub(crate) struct PingoraH2UpstreamSession {
    connector: PingoraH2Connector,
    peer: HttpPeer,
    session: Option<Http2Session>,
    reused: bool,
    state: PingoraH2ExchangeState,
    request_method: Option<Method>,
}

enum PingoraH2Connector {
    Dedicated(Arc<Connector>),
    Negotiated(Arc<HttpConnector>),
}

impl PingoraH2Connector {
    async fn release(
        &self,
        session: Http2Session,
        peer: &HttpPeer,
        idle_timeout: Option<std::time::Duration>,
    ) {
        match self {
            Self::Dedicated(connector) => {
                connector.release_http_session(session, peer, idle_timeout);
            }
            Self::Negotiated(connector) => {
                connector
                    .release_http_session(PingoraHttpSession::H2(session), peer, idle_timeout)
                    .await;
            }
        }
    }
}

#[derive(Clone, Copy, Eq, PartialEq)]
enum PingoraH2ExchangeState {
    Acquired,
    RequestComplete,
    ResponseComplete,
    Closed,
}

impl PingoraH2UpstreamSession {
    pub(crate) fn from_negotiated(
        connector: Arc<HttpConnector>,
        peer: HttpPeer,
        session: Http2Session,
        reused: bool,
        metrics: &Metrics,
    ) -> Self {
        metrics
            .ingress_observations()
            .record_pingora_h2_stream_capacity(session.conn.free_stream_slots());
        Self {
            connector: PingoraH2Connector::Negotiated(connector),
            peer,
            session: Some(session),
            reused,
            state: PingoraH2ExchangeState::Acquired,
            request_method: None,
        }
    }

    pub async fn acquire(
        connector: Arc<Connector>,
        mut peer: HttpPeer,
        identity: &PingoraUpstreamConnectionIdentity,
        acquire_lock: Arc<RwLock<()>>,
        metrics: &Metrics,
    ) -> Result<Self> {
        if identity.protocol != UpstreamProtocol::Http2 {
            return Err(Error::explain(
                InternalError,
                "HTTP/2 session acquisition requires an HTTP/2 connection identity",
            ));
        }
        peer.options.alpn = ALPN::H2;
        peer.group_key = identity.pool_key();
        let reused_session = {
            let _reuse_guard = acquire_lock.read().await;
            connector.reused_http_session(&peer).await?
        };
        let (mut session, reused) = if let Some(session) = reused_session {
            (PingoraHttpSession::H2(session), true)
        } else {
            let _connect_guard = acquire_lock.write().await;
            if let Some(session) = connector.reused_http_session(&peer).await? {
                (PingoraHttpSession::H2(session), true)
            } else {
                metrics.ingress_observations().inc_pingora_pool_saturation();
                (connector.new_http_session::<_, ()>(&peer).await?, false)
            }
        };
        session.set_read_timeout(peer.options.read_timeout);
        session.set_write_timeout(peer.options.write_timeout);
        let session = match session {
            PingoraHttpSession::H2(session) => session,
            mut session => {
                session.shutdown().await;
                return Err(Error::explain(
                    InternalError,
                    "Pingora returned a non-HTTP/2 upstream session",
                ));
            }
        };
        metrics
            .ingress_observations()
            .record_pingora_h2_stream_capacity(session.conn.free_stream_slots());
        Ok(Self {
            connector: PingoraH2Connector::Dedicated(connector),
            peer,
            session: Some(session),
            reused,
            state: PingoraH2ExchangeState::Acquired,
            request_method: None,
        })
    }

    pub fn session(&self) -> &Http2Session {
        let Some(session) = self.session.as_ref() else {
            unreachable!("Pingora H2 session ownership already released");
        };
        session
    }

    pub fn session_mut(&mut self) -> &mut Http2Session {
        let Some(session) = self.session.as_mut() else {
            unreachable!("Pingora H2 session ownership already released");
        };
        session
    }

    pub async fn write_request(
        &mut self,
        head: &UpstreamRequestHead,
        mut body: UpstreamBody,
    ) -> Result<(), ProxyError> {
        if self.state != PingoraH2ExchangeState::Acquired {
            self.close().await;
            return Err(ProxyError::RequestProtocol(
                RequestFailure::Http2RequestAlreadyWritten,
            ));
        }
        let header = match translate_pingora_h2_request_header(head) {
            Ok(header) => header,
            Err(error) => {
                self.mark_connection_draining_on_goaway(&error);
                self.close().await;
                return Err(classify_pingora_h2_error(&error, self.reused));
            }
        };
        if let Err(error) = self.session_mut().write_request_header(header, false) {
            self.mark_connection_draining_on_goaway(&error);
            self.close().await;
            return Err(classify_pingora_h2_error(&error, self.reused));
        }
        self.request_method = Some(head.method.clone());

        let mut ended = false;
        while let Some(frame) = body.recv().await {
            if ended {
                self.close().await;
                return Err(ProxyError::RequestProtocol(
                    RequestFailure::Http2FramesAfterTrailers,
                ));
            }
            match frame {
                Ok(UpstreamBodyFrame::Data(data)) if data.is_empty() => {}
                Ok(UpstreamBodyFrame::Data(data)) => {
                    if let Err(error) = self.session_mut().write_request_body(data, false).await {
                        self.mark_connection_draining_on_goaway(&error);
                        self.close().await;
                        return Err(classify_pingora_h2_error(&error, self.reused));
                    }
                }
                Ok(UpstreamBodyFrame::Trailers(trailers)) => {
                    let Some(mut writer) = self.session_mut().take_request_body_writer() else {
                        self.close().await;
                        return Err(ProxyError::RequestProtocol(
                            RequestFailure::Http2RequestBodyAlreadyComplete,
                        ));
                    };
                    if let Err(error) = writer.send_trailers(trailers) {
                        if error.is_go_away() {
                            self.session().conn.mark_shutdown();
                        }
                        self.close().await;
                        return Err(ProxyError::Protocol(error.to_string()));
                    }
                    ended = true;
                }
                Err(error) => {
                    self.close().await;
                    return Err(error);
                }
            }
        }

        if !ended && let Err(error) = self.session_mut().finish_request_body() {
            self.mark_connection_draining_on_goaway(&error);
            self.close().await;
            return Err(classify_pingora_h2_error(&error, self.reused));
        }
        self.state = PingoraH2ExchangeState::RequestComplete;
        Ok(())
    }

    pub async fn read_response(
        mut self,
        lifecycle: UpstreamExchangeLifecycle,
        body_wake: Option<UpstreamBodyWake>,
    ) -> Result<UpstreamExchangeResponse, ProxyError> {
        if self.state != PingoraH2ExchangeState::RequestComplete {
            self.close().await;
            let detail = "Pingora HTTP/2 response read before request completion".to_string();
            return Err(ProxyError::Protocol(detail));
        }
        let response_header = self.session_mut().read_response_header().await;
        if let Err(error) = response_header {
            let classified = classify_pingora_h2_error(&error, self.reused);
            self.mark_connection_draining_on_goaway(&error);
            self.close().await;
            return Err(classified);
        }

        let Some(response) = self.session().response_header() else {
            let detail =
                "Pingora HTTP/2 response header is unavailable after reading it".to_string();
            self.close().await;
            return Err(ProxyError::Protocol(detail));
        };
        let head = UpstreamResponseHead {
            status: response.status,
            version: response.version,
            headers: response.headers.clone(),
        };
        let (frames, body) = upstream_response_body_channel();
        tokio::spawn(pump_pingora_h2_response(self, frames, lifecycle, body_wake));
        Ok(UpstreamExchangeResponse {
            head,
            body,
            upgrade: None,
        })
    }

    pub async fn release(mut self) {
        if self.state != PingoraH2ExchangeState::ResponseComplete {
            self.close().await;
            return;
        }
        let Some(session) = self.session.take() else {
            return;
        };
        let reusable = !session.conn.is_closed() && !session.conn.is_shutting_down();
        if !reusable {
            session.conn.mark_shutdown();
        }
        self.connector
            .release(session, &self.peer, self.peer.options.idle_timeout)
            .await;
    }

    pub async fn shutdown(mut self) {
        self.close().await;
    }

    fn mark_connection_draining_on_goaway(&self, error: &Error) {
        if error
            .root_cause()
            .downcast_ref::<h2::Error>()
            .is_some_and(h2::Error::is_go_away)
        {
            self.session().conn.mark_shutdown();
        }
    }

    async fn close(&mut self) {
        self.state = PingoraH2ExchangeState::Closed;
        if let Some(mut session) = self.session.take() {
            session.shutdown();
            self.connector
                .release(session, &self.peer, self.peer.options.idle_timeout)
                .await;
        }
    }
}

async fn fail_pingora_h2_response(
    session: PingoraH2UpstreamSession,
    frames: &mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    _lifecycle: UpstreamExchangeLifecycle,
    body_wake: Option<&UpstreamBodyWake>,
    error: Box<Error>,
) {
    let frame_error = classify_pingora_h2_error(&error, session.reused);
    session.mark_connection_draining_on_goaway(&error);
    let _ = send_upstream_body_frame(frames, body_wake, Err(frame_error)).await;
    session.shutdown().await;
}

async fn pump_pingora_h2_response(
    mut session: PingoraH2UpstreamSession,
    frames: mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    lifecycle: UpstreamExchangeLifecycle,
    body_wake: Option<UpstreamBodyWake>,
) {
    loop {
        match session.session_mut().read_response_body().await {
            Ok(Some(data)) => {
                if !send_upstream_body_frame(
                    &frames,
                    body_wake.as_ref(),
                    Ok(UpstreamBodyFrame::Data(data)),
                )
                .await
                {
                    session.shutdown().await;
                    return;
                }
            }
            Ok(None) => break,
            Err(error) => {
                fail_pingora_h2_response(session, &frames, lifecycle, body_wake.as_ref(), error)
                    .await;
                return;
            }
        }
    }

    let trailers = session.session_mut().read_trailers().await;
    match trailers {
        Ok(Some(headers)) => {
            if !send_upstream_body_frame(
                &frames,
                body_wake.as_ref(),
                Ok(UpstreamBodyFrame::Trailers(headers)),
            )
            .await
            {
                session.shutdown().await;
                return;
            }
        }
        Ok(None) => {}
        Err(error) => {
            fail_pingora_h2_response(session, &frames, lifecycle, body_wake.as_ref(), error).await;
            return;
        }
    }

    match session.session_mut().check_response_end_or_error() {
        Ok(true) => {}
        Ok(false) => {
            fail_invalid_pingora_h2_response(
                session,
                &frames,
                body_wake.as_ref(),
                RequestFailure::Http2ResponseStreamNotClosed,
            )
            .await;
            return;
        }
        Err(error) => {
            fail_pingora_h2_response(session, &frames, lifecycle, body_wake.as_ref(), error).await;
            return;
        }
    }

    let Some(request_method) = session.request_method.as_ref() else {
        fail_invalid_pingora_h2_response(
            session,
            &frames,
            body_wake.as_ref(),
            RequestFailure::Http2ResponseStreamNotClosed,
        )
        .await;
        return;
    };
    let Some(response) = session.session().response_header() else {
        session.session().conn.mark_shutdown();
        let detail = "Pingora HTTP/2 response header is unavailable while pumping the body";
        let _ = send_upstream_body_frame(
            &frames,
            body_wake.as_ref(),
            Err(ProxyError::Protocol(detail.to_string())),
        )
        .await;
        session.shutdown().await;
        return;
    };
    if !response_body_length_matches(
        request_method,
        response.status,
        &response.headers,
        session.session().body_bytes_received(),
    ) {
        fail_invalid_pingora_h2_response(
            session,
            &frames,
            body_wake.as_ref(),
            RequestFailure::Http2ResponseBodyLengthMismatch,
        )
        .await;
        return;
    }

    session.state = PingoraH2ExchangeState::ResponseComplete;
    session.release().await;
    wake_upstream_body_consumer(body_wake.as_ref());
}

async fn fail_invalid_pingora_h2_response(
    session: PingoraH2UpstreamSession,
    frames: &mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    body_wake: Option<&UpstreamBodyWake>,
    failure: RequestFailure,
) {
    session.session().conn.mark_shutdown();
    let _ = send_invalid_h2_response_error(frames, body_wake, failure).await;
    session.shutdown().await;
}

async fn send_invalid_h2_response_error(
    frames: &mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    body_wake: Option<&UpstreamBodyWake>,
    failure: RequestFailure,
) -> bool {
    send_upstream_body_frame(frames, body_wake, Err(ProxyError::RequestProtocol(failure))).await
}

fn response_body_length_matches(
    request_method: &Method,
    status: StatusCode,
    headers: &hyper::http::HeaderMap,
    bytes_received: usize,
) -> bool {
    if request_method == Method::HEAD || response_status_forbids_body(status) {
        return true;
    }

    match declared_content_length(headers) {
        Ok(Some(expected_bytes)) => expected_bytes == bytes_received,
        Ok(None) => true,
        Err(()) => false,
    }
}

fn declared_content_length(headers: &hyper::http::HeaderMap) -> Result<Option<usize>, ()> {
    let mut expected = None;
    for value in headers.get_all(hyper::http::header::CONTENT_LENGTH) {
        let value = value.to_str().map_err(|_| ())?;
        for token in value.split(',') {
            let length = token.trim().parse::<usize>().map_err(|_| ())?;
            if expected.is_some_and(|expected| expected != length) {
                return Err(());
            }
            expected = Some(length);
        }
    }
    Ok(expected)
}

#[cfg(test)]
mod tests {
    use hyper::http::{HeaderMap, HeaderValue};
    use impulse_errors::{ProxyError, RequestFailure};

    use super::response_body_length_matches;

    fn content_length_headers(content_length: &'static str) -> HeaderMap {
        HeaderMap::from_iter([(
            hyper::http::header::CONTENT_LENGTH,
            HeaderValue::from_static(content_length),
        )])
    }

    #[test]
    fn rejects_http2_response_with_mismatched_content_length() {
        assert!(!response_body_length_matches(
            &hyper::http::Method::GET,
            hyper::http::StatusCode::OK,
            &content_length_headers("5"),
            3,
        ));
        assert!(response_body_length_matches(
            &hyper::http::Method::GET,
            hyper::http::StatusCode::OK,
            &content_length_headers("3"),
            3,
        ));
    }

    #[test]
    fn accepts_identical_repeated_content_lengths() {
        let mut headers = content_length_headers("3");
        headers.append(
            hyper::http::header::CONTENT_LENGTH,
            HeaderValue::from_static("3"),
        );
        assert!(response_body_length_matches(
            &hyper::http::Method::GET,
            hyper::http::StatusCode::OK,
            &headers,
            3,
        ));

        let headers = content_length_headers("3, 3");
        assert!(response_body_length_matches(
            &hyper::http::Method::GET,
            hyper::http::StatusCode::OK,
            &headers,
            3,
        ));
    }

    #[test]
    fn rejects_conflicting_content_length_values() {
        assert!(!response_body_length_matches(
            &hyper::http::Method::GET,
            hyper::http::StatusCode::OK,
            &content_length_headers("3, 4"),
            3,
        ));
    }

    #[test]
    fn ignores_content_length_for_responses_without_a_body() {
        for (method, status) in [
            (hyper::http::Method::HEAD, hyper::http::StatusCode::OK),
            (
                hyper::http::Method::GET,
                hyper::http::StatusCode::NO_CONTENT,
            ),
            (
                hyper::http::Method::GET,
                hyper::http::StatusCode::RESET_CONTENT,
            ),
            (
                hyper::http::Method::GET,
                hyper::http::StatusCode::NOT_MODIFIED,
            ),
        ] {
            assert!(response_body_length_matches(
                &method,
                status,
                &content_length_headers("5"),
                0,
            ));
        }
    }

    #[tokio::test]
    async fn incomplete_h2_response_sends_terminal_error_before_channel_close() {
        let (frames, mut body) = super::upstream_response_body_channel();

        assert!(
            super::send_invalid_h2_response_error(
                &frames,
                None,
                RequestFailure::Http2ResponseStreamNotClosed,
            )
            .await
        );
        assert!(matches!(
            body.recv().await,
            Some(Err(ProxyError::RequestProtocol(
                RequestFailure::Http2ResponseStreamNotClosed
            )))
        ));

        drop(frames);
        assert!(body.recv().await.is_none());
    }
}
