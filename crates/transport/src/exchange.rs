use std::{
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
};

use bytes::Bytes;
use hyper::http::{HeaderMap, Method, StatusCode, Uri, Version};
use impulse_contracts::TunnelMode;
use impulse_errors::ProxyError;
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    sync::{OwnedSemaphorePermit, mpsc, oneshot},
};

#[derive(Clone, Debug)]
pub struct UpstreamRequestHead {
    pub method: Method,
    pub uri: Uri,
    pub version: Version,
    pub headers: HeaderMap,
}

#[derive(Clone, Debug)]
pub struct UpstreamResponseHead {
    pub status: StatusCode,
    pub version: Version,
    pub headers: HeaderMap,
}

#[derive(Debug)]
pub enum UpstreamBodyFrame {
    /// Move body storage across the transport boundary without materializing a `Vec`.
    Data(Bytes),
    Trailers(HeaderMap),
}

pub type UpstreamBody = mpsc::Receiver<Result<UpstreamBodyFrame, ProxyError>>;
pub type UpstreamBodyWake = Arc<dyn Fn() + Send + Sync>;

pub(crate) fn wake_upstream_body_consumer(body_wake: Option<&UpstreamBodyWake>) {
    if let Some(body_wake) = body_wake {
        body_wake();
    }
}

pub(crate) async fn send_upstream_body_frame(
    frames: &mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    body_wake: Option<&UpstreamBodyWake>,
    frame: Result<UpstreamBodyFrame, ProxyError>,
) -> bool {
    if frames.send(frame).await.is_err() {
        return false;
    }
    wake_upstream_body_consumer(body_wake);
    true
}

pub(crate) fn upstream_response_body_channel() -> (
    mpsc::Sender<Result<UpstreamBodyFrame, ProxyError>>,
    UpstreamBody,
) {
    mpsc::channel(16)
}

pub(crate) struct UpstreamInflightPermit {
    pub(crate) _permit: OwnedSemaphorePermit,
}

pub(crate) struct UpstreamExchangeLifecycle {
    pub _inflight_permit: UpstreamInflightPermit,
}

pub trait UpstreamTunnelIo: AsyncRead + AsyncWrite + Send + Unpin {}

impl<T> UpstreamTunnelIo for T where T: AsyncRead + AsyncWrite + Send + Unpin {}

pub struct UpstreamTunnel {
    mode: TunnelMode,
    io: Box<dyn UpstreamTunnelIo>,
    lifecycle: UpstreamExchangeLifecycle,
}

impl UpstreamTunnel {
    pub(crate) fn new(
        mode: TunnelMode,
        io: Box<dyn UpstreamTunnelIo>,
        lifecycle: UpstreamExchangeLifecycle,
    ) -> Self {
        Self {
            mode,
            io,
            lifecycle,
        }
    }

    pub fn into_parts(self) -> (TunnelMode, Box<dyn UpstreamTunnelIo>) {
        (
            self.mode,
            Box::new(UpstreamTunnelLease {
                io: self.io,
                _lifecycle: self.lifecycle,
            }),
        )
    }
}

struct UpstreamTunnelLease {
    io: Box<dyn UpstreamTunnelIo>,
    _lifecycle: UpstreamExchangeLifecycle,
}

impl AsyncRead for UpstreamTunnelLease {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(self.io.as_mut()).poll_read(cx, buf)
    }
}

impl AsyncWrite for UpstreamTunnelLease {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        Pin::new(self.io.as_mut()).poll_write(cx, buf)
    }

    fn poll_flush(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.io.as_mut()).poll_flush(cx)
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Pin::new(self.io.as_mut()).poll_shutdown(cx)
    }
}

pub struct UpstreamUpgrade {
    pub tunnel: oneshot::Receiver<Result<UpstreamTunnel, ProxyError>>,
}

pub struct UpstreamExchangeRequest {
    pub head: UpstreamRequestHead,
    pub body: UpstreamBody,
}

pub struct UpstreamExchangeResponse {
    pub head: UpstreamResponseHead,
    pub body: UpstreamBody,
    pub upgrade: Option<UpstreamUpgrade>,
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::*;

    #[tokio::test]
    async fn queued_upstream_body_frame_wakes_consumer() {
        let (frames, mut body) = upstream_response_body_channel();
        let wakes = Arc::new(AtomicUsize::new(0));
        let wake_count = Arc::clone(&wakes);
        let body_wake: UpstreamBodyWake = Arc::new(move || {
            wake_count.fetch_add(1, Ordering::Relaxed);
        });

        assert!(
            send_upstream_body_frame(
                &frames,
                Some(&body_wake),
                Ok(UpstreamBodyFrame::Data(Bytes::from_static(b"body"))),
            )
            .await
        );

        assert_eq!(wakes.load(Ordering::Relaxed), 1);
        assert!(matches!(body.try_recv(), Ok(Ok(UpstreamBodyFrame::Data(data))) if data == "body"));
    }
}
