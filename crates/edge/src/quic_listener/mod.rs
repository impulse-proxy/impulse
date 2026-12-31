//! Internal listener subsystem façade.
//!
//! This module owns startup, worker orchestration, request ingress, and
//! control-plane wiring for the QUIC listener. The crate root
//! re-exports the narrow worker/runtime entrypoints that external callers should
//! depend on.

use core::net::SocketAddr;
use std::{
    collections::{HashMap, HashSet},
    net::UdpSocket,
    sync::{Arc, RwLock, atomic::Ordering},
    time::{Duration, Instant},
};

use boring::{
    pkey::{PKey, Private},
    ssl::{NameType, SelectCertError, SslContextBuilder, SslMethod, SslVerifyMode},
    x509::X509,
};
use bytes::Bytes;
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, combinators::BoxBody};
use hyper::body::Incoming;
#[cfg(test)]
use impulse_bridge::response::should_strip_response_header;
use impulse_bridge::response::{
    ResponseBodyMode, ResponseNormalizationProtocol, ResponseProtocolConstraints,
    normalize_response_trailers,
};
use impulse_config::{
    backend_endpoint::{BackendEndpoint, BackendScheme},
    config::{ClientAuth, ControlApi as ControlApiConfig},
    runtime::{ListenerRuntimeConfig, RuntimeListenerTls, RuntimeTlsIdentity},
};
use impulse_errors::{PoolError, ProxyError, RequestFailure};
use impulse_lb::upstream_pool::UpstreamPool;
use impulse_operations::watchdog::WatchdogCoordinator;
use log::{debug, error, info, warn};
use quiche::{Config, h3::NameValue};
use rand::RngCore;
use rustls::{
    RootCertStore, ServerConfig as RustlsServerConfig,
    pki_types::{CertificateDer, PrivateKeyDer},
    server::{
        ClientHello, ResolvesServerCert, ResolvesServerCertUsingSni, WebPkiClientVerifier,
        danger::ClientCertVerifier,
    },
    sign::CertifiedKey,
};
use rustls_pki_types::pem::PemObject;
use serde_json::json;
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    sync::{Semaphore, mpsc, mpsc::error::TrySendError, oneshot},
};
use tracing::{Instrument, info_span};

#[cfg(test)]
use crate::runtime::bundle::RuntimeBundleHandle;
use crate::{
    ChannelBody, Metrics, OverloadShedReason, RouteOutcome,
    constants::{
        DEFAULT_SCID_LEN_BYTES, MAX_UDP_PAYLOAD_BYTES, MIN_SCID_LEN_BYTES,
        REQUEST_CHUNK_CHANNEL_CAPACITY, RESET_TOKEN_LEN_BYTES, RESPONSE_CHUNK_BYTES_LIMIT,
        RESPONSE_CHUNK_CHANNEL_CAPACITY, SCID_ROTATION_PACKET_THRESHOLD, scid_rotation_interval,
    },
    resilience::runtime::RuntimeResilience,
    routing::decision::RouteDecisionReason,
    runtime::{
        connection::{
            quic::{QuicConnection, QuicConnectionErrorSnapshot},
            request::RequestEnvelope,
            response::{ForwardResult, ForwardSuccess, ResponseChunk, UpstreamResult},
            stream::{CancellationReason, TerminalReason, TunnelMode},
        },
        listener::Http3Service,
        tls::{
            inventory::{
                ListenerTlsInventory, RuntimeLoadedClientAuthCa, RuntimeLoadedTlsIdentity,
                RuntimeTlsCertificateMetadata,
            },
            store::{ListenerTlsReloadState, ListenerTlsReloadStore},
        },
    },
};

mod admission;
mod async_runtime;
mod connection;
mod control_api;
mod control_plane;
mod forwarding;
mod metrics;
mod protocol;
mod runtime_endpoint;
mod runtime_state;
mod shutdown;
mod startup;
mod tls_runtime;
mod validation;
mod workers;

#[cfg(feature = "jwt-auth")]
pub(crate) use admission::{
    CompiledStaticJwtKey, compile_static_jwt_keys, log_jwt_validation_rejection,
    observe_jwt_validation_failure, validate_jwt_token_for_generation_with_static_keys,
};
pub(crate) use async_runtime::{configure_async_runtime, install_control_plane_runtime};
pub(in crate::quic_listener) use async_runtime::{
    control_plane_runtime_handle, runtime_handle, spawn_async_task,
};
use connection::maybe_log_quic_connection_error;
#[cfg(feature = "bench-support")]
pub use forwarding::BenchmarkLbKeyCase;
#[cfg(feature = "bench-support")]
pub use forwarding::BenchmarkStreamProgressCase;
#[cfg(feature = "external-auth")]
pub(crate) use forwarding::execute_external_auth_request;
pub(crate) use forwarding::{
    BackendCandidate, ForwardingSelectionService, SelectionScope, TargetResolutionRequest,
};
use forwarding::{
    ForwardingExecutionCtx, ForwardingSharedCtx, H3RequestHandlingConfig,
    RequestFinalizationConfig, StreamProgressConfig,
};
pub(in crate::quic_listener) use protocol::can_poll_upstream_result;
pub(crate) use protocol::collect_h3_trailers;
#[cfg(test)]
pub(in crate::quic_listener) use protocol::{
    is_bodyless_request_mode, is_connect_tunnel_response, should_strip_h3_response_header,
};
pub use runtime_state::ListenerWorkerRuntimeState;
use validation::{
    RequestBufferError, extract_header_value, generated_span_id, generated_trace_id,
    parse_traceparent, trace_id_seed, validate_request_headers,
};
pub use workers::{
    ListenerWorkerGroupConfig, release_shard_queue_bytes, shard_index_for_peer,
    spawn_listener_worker_group, try_reserve_shard_queue_bytes,
};
use x509_parser::{extensions::GeneralName, parse_x509_certificate};

#[cfg(test)]
pub(crate) use crate::runtime::subsystem_mapping::{
    load_balancing_backend_inputs, load_balancing_strategy_input, upstream_pool_from_runtime,
};

struct ListenerRuntimeSettings {
    backend_timeout: Duration,
    backend_body_idle_timeout: Duration,
    backend_body_total_timeout: Duration,
    client_body_idle_timeout: Duration,
    backend_total_request_timeout: Duration,
    drain_timeout: Duration,
    max_active_connections: usize,
    max_streams_per_connection: usize,
    max_request_body_bytes: usize,
    max_response_body_bytes: usize,
    request_buffer_global_cap_bytes: usize,
    unknown_length_response_prebuffer_bytes: usize,
}

type LbHeaderLookup<'a> = crate::edge_core::request_execution::RequestHeaderLookup<'a>;

impl Http3Service {
    fn random_reset_token() -> u128 {
        let mut token = [0u8; RESET_TOKEN_LEN_BYTES];
        rand::thread_rng().fill_bytes(&mut token);
        u128::from_be_bytes(token)
    }

    fn maybe_rotate_scid(
        connection: &mut QuicConnection,
        metrics: &Metrics,
        packet_route_id: Option<impulse_http3_ingress::PacketRouteId>,
    ) {
        if !connection.quic.is_established() {
            return;
        }

        let now = Instant::now();
        let elapsed = now.saturating_duration_since(connection.last_scid_rotation);
        if connection.packets_since_rotation < SCID_ROTATION_PACKET_THRESHOLD
            && elapsed < scid_rotation_interval()
        {
            return;
        }

        if connection.quic.scids_left() == 0 {
            return;
        }

        let cid_len = connection
            .quic
            .source_id()
            .as_ref()
            .len()
            .max(MIN_SCID_LEN_BYTES);
        let mut cid_bytes = vec![0u8; cid_len];
        rand::thread_rng().fill_bytes(&mut cid_bytes);
        if let Some(route_id) = packet_route_id {
            route_id.encode_into_cid(&mut cid_bytes);
        }

        let new_scid = quiche::ConnectionId::from_ref(&cid_bytes);
        let reset_token = Self::random_reset_token();

        match connection.quic.new_scid(&new_scid, reset_token, true) {
            Ok(seq) => {
                connection.last_scid_rotation = now;
                connection.packets_since_rotation = 0;
                metrics.ingress_observations().inc_scid_rotation();
                debug!(
                    "Issued new SCID seq={} cid={}",
                    seq,
                    hex::encode(&cid_bytes)
                );
            }
            Err(e) => {
                debug!("SCID rotation skipped: {:?}", e);
            }
        }
    }

    pub fn poll(&mut self) {
        // Mio reports edge-triggered readiness, so consume every queued datagram before waiting
        // for another readable event.
        loop {
            if !self.poll_preamble() {
                return;
            }

            let (len, peer) = match self
                .socket
                .recv_from(self.worker_context.recv_buf.as_mut_slice())
            {
                Ok(v) => v,
                Err(ref e)
                    if e.kind() == std::io::ErrorKind::WouldBlock
                        || e.kind() == std::io::ErrorKind::TimedOut =>
                {
                    self.handle_timeouts();
                    return;
                }
                Err(_) => return,
            };

            debug!("Received UDP datagram ({} bytes)", len);
            let local_addr = self.local_addr;
            let packet_ptr = self.worker_context.recv_buf.as_mut_ptr();
            // SAFETY: `packet_ptr` points into the worker context's receive buffer and remains valid
            // for this call. We do not access that buffer again until `process_datagram_inner` returns.
            let packet = unsafe { std::slice::from_raw_parts_mut(packet_ptr, len) };
            self.process_datagram_inner(peer, local_addr, packet);
        }
    }

    pub fn poll_idle(&mut self) {
        if !self.poll_preamble() {
            return;
        }
        self.handle_timeouts();
    }

    pub(super) fn has_in_flight_requests(&self) -> bool {
        self.connection_registry.has_active_streams()
    }

    pub fn process_datagram(
        &mut self,
        peer: SocketAddr,
        local_addr: SocketAddr,
        packet: &mut [u8],
    ) {
        if !self.poll_preamble() {
            return;
        }
        self.process_datagram_inner(peer, local_addr, packet);
    }

    fn process_datagram_inner(
        &mut self,
        peer: SocketAddr,
        local_addr: SocketAddr,
        packet: &mut [u8],
    ) {
        self.metrics.ingress_observations().inc_ingress_packet();

        let header = match quiche::Header::from_slice(packet, quiche::MAX_CONN_ID_LEN) {
            Ok(hdr) => hdr,
            Err(_) => {
                error!("Failed to parse QUIC packet header");
                self.metrics.ingress_observations().inc_ingress_bad_header();
                return;
            }
        };
        let packet_type = header.ty;
        let header_has_token = header.token.is_some();
        let dcid = header.dcid.as_ref();

        if packet_type == quiche::Type::VersionNegotiation {
            let len = match quiche::negotiate_version(
                &header.scid,
                &header.dcid,
                self.worker_context.send_buf.as_mut_slice(),
            ) {
                Ok(len) => len,
                Err(e) => {
                    error!("Version negotiation failed: {:?}", e);
                    self.metrics
                        .ingress_observations()
                        .inc_ingress_version_neg_failed();
                    return;
                }
            };

            if let Err(e) = self
                .socket
                .send_to(&self.worker_context.send_buf[..len], peer)
            {
                error!("Failed to send version negotiation: {:?}", e);
            }
            return;
        }

        debug!("Looking up connection with DCID: {:?}", hex::encode(dcid));
        let existing_connection =
            self.connection_registry
                .take_existing_connection(dcid, peer, packet_type);
        let connection = existing_connection.or_else(|| {
            let created = self.take_or_create_connection(
                peer,
                local_addr,
                packet_type,
                dcid,
                header_has_token,
            );
            if created.is_some() {
                debug!("Created new connection for {}", peer);
            } else {
                debug!(
                    "Dropping packet for unknown connection from {} (DCID: {:?})",
                    peer,
                    hex::encode(dcid)
                );
            }
            created
        });
        let Some((mut connection, current_primary)) = connection else {
            return;
        };

        let recv_info = quiche::RecvInfo {
            from: peer,
            to: local_addr,
        };

        if let Err(e) = connection.quic.recv(packet, recv_info) {
            error!("QUIC recv failed: {:?}", e);
            Self::release_connection_streams(&mut connection, &self.metrics);
            self.discard_connection(&connection);
            return;
        }

        if let Some(err) = connection.quic.peer_error() {
            maybe_log_quic_connection_error(
                "peer",
                connection.peer_address,
                connection.quic.trace_id(),
                err,
                &mut connection.last_peer_error_snapshot,
            );
        }

        if let Some(err) = connection.quic.local_error() {
            maybe_log_quic_connection_error(
                "local",
                connection.peer_address,
                connection.quic.trace_id(),
                err,
                &mut connection.last_local_error_snapshot,
            );
        }

        connection.last_activity = Instant::now();
        connection.packets_since_rotation = connection.packets_since_rotation.saturating_add(1);

        // Debug logs
        debug!(
            "QUIC connection state - established: {}, in_early_data: {}, closed: {}",
            connection.quic.is_established(),
            connection.quic.is_in_early_data(),
            connection.quic.is_closed()
        );

        self.maybe_record_quic_tls_observation(&mut connection);
        self.maybe_record_quic_tls_handshake_failure(&mut connection);

        if self.require_client_cert
            && connection.quic.is_established()
            && connection.quic.peer_cert().is_none()
        {
            if !connection.tls_client_auth_failure_recorded {
                self.metrics
                    .ingress_observations()
                    .record_downstream_tls_handshake_failure(
                        &Self::listener_label(&self.config),
                        "missing_client_cert",
                    );
                connection.tls_client_auth_failure_recorded = true;
            }
            warn!(
                "closing connection {}: downstream mTLS requires a client certificate",
                connection.quic.trace_id()
            );
            let _ = connection
                .quic
                .close(true, 0x01A0, b"client certificate required");
        }

        let shared_ctx = ForwardingSharedCtx {
            metrics: Arc::clone(&self.metrics),
            pinned_generation: self.runtime_state.pinned_generation(),
            runtime_generation: self.runtime_state.shared_state().generation_state(),
            resilience: &self.resilience,
            pingora_load_balancing: self
                .runtime_state
                .shared_state()
                .generation_state()
                .pingora_load_balancing
                .as_ref(),
            generation: self.runtime_state.generation(),
            worker_slot: self.metrics.current_worker_slot(),
            shard_wake_signal: self.shard_wake_signal.clone(),
        };
        let exec_ctx = ForwardingExecutionCtx {
            upstream_transport_pool: Arc::clone(
                &self
                    .runtime_state
                    .shared_state()
                    .shared_services()
                    .transport_pool,
            ),
            backend_endpoints: Arc::clone(
                &self
                    .runtime_state
                    .shared_state()
                    .generation_state()
                    .backend_endpoints_by_id,
            ),
            upstream_inflight: &self.upstream_inflight,
            global_inflight: Arc::clone(&self.global_inflight),
            #[cfg(feature = "response-cache")]
            response_cache: self
                .runtime_bundle
                .as_ref()
                .and_then(|runtime| runtime.response_cache()),
        };
        let progress_config = StreamProgressConfig {
            backend_body_idle_timeout: self.backend_body_idle_timeout,
            backend_body_total_timeout: self.backend_body_total_timeout,
            max_response_body_bytes: self.max_response_body_bytes,
            unknown_length_response_prebuffer_bytes: self.unknown_length_response_prebuffer_bytes,
            client_body_idle_timeout: self.client_body_idle_timeout,
            alt_svc_value: self.alt_svc_value.clone(),
        };
        let access_log = self
            .runtime_state
            .pinned_generation()
            .map(|runtime| runtime.startup().log_config.access)
            .unwrap_or_default();
        let request_config = H3RequestHandlingConfig::new(
            RequestFinalizationConfig {
                routing_transparency_enabled: self.config.observability.routing.enabled,
                routing_transparency_include_reason: self
                    .config
                    .observability
                    .routing
                    .include_reason,
                routing_transparency_expose_header: self.config.observability.routing.expose_header,
                routing_transparency_header_name: self
                    .config
                    .observability
                    .routing
                    .header_name
                    .as_str(),
                access_log,
                backend_total_request_timeout: self.backend_total_request_timeout,
            },
            self.max_request_body_bytes,
            self.request_buffer_global_cap_bytes,
            self.config.observability.tracing.enabled,
            self.max_streams_per_connection,
            Arc::clone(&self.worker_context.body_buffer_pool),
        );

        if !connection.quic.is_closed()
            && (connection.quic.is_established() || connection.quic.is_in_early_data())
            && let Err(e) = Self::handle_h3(
                &mut self.worker_context,
                &mut connection,
                &shared_ctx,
                &exec_ctx,
                &progress_config,
                &request_config,
            )
        {
            error!("HTTP/3 handling failed: {:?}", e);
            let _ = connection
                .quic
                .close(true, 0x1, b"http3 protocol handling error");
        }

        if !connection.quic.is_closed() {
            Self::advance_connection_streams(
                &self.socket,
                &mut connection,
                self.worker_context.send_buf.as_mut_slice(),
                &shared_ctx,
                &exec_ctx,
                &progress_config,
                "packet path",
            );
        }

        Self::maybe_rotate_scid(&mut connection, &self.metrics, self.packet_route_id);

        Self::flush_send(
            &self.socket,
            self.worker_context.send_buf.as_mut_slice(),
            &mut connection,
        );
        Self::handle_timeout(
            &self.socket,
            self.worker_context.send_buf.as_mut_slice(),
            &mut connection,
        );

        if !connection.quic.is_closed() {
            let new_primary = self.connection_registry.register_connection(connection);
            debug!(
                "Storing connection with key: {:02x?} (previous: {:02x?})",
                new_primary, current_primary
            );
            self.refresh_active_connection_metric();
        } else {
            Self::release_connection_streams(&mut connection, &self.metrics);
            self.discard_connection(&connection);
            debug!("Connection closed, not storing");
        }
    }

    fn handle_timeouts(&mut self) {
        if self.connection_registry.is_empty() {
            return;
        }

        let send_buf = self.worker_context.send_buf.as_mut_slice();
        let shared_ctx = ForwardingSharedCtx {
            metrics: Arc::clone(&self.metrics),
            pinned_generation: self.runtime_state.pinned_generation(),
            runtime_generation: self.runtime_state.shared_state().generation_state(),
            resilience: &self.resilience,
            pingora_load_balancing: self
                .runtime_state
                .shared_state()
                .generation_state()
                .pingora_load_balancing
                .as_ref(),
            generation: self.runtime_state.generation(),
            worker_slot: self.metrics.current_worker_slot(),
            shard_wake_signal: self.shard_wake_signal.clone(),
        };
        let exec_ctx = ForwardingExecutionCtx {
            upstream_transport_pool: Arc::clone(
                &self
                    .runtime_state
                    .shared_state()
                    .shared_services()
                    .transport_pool,
            ),
            backend_endpoints: Arc::clone(
                &self
                    .runtime_state
                    .shared_state()
                    .generation_state()
                    .backend_endpoints_by_id,
            ),
            upstream_inflight: &self.upstream_inflight,
            global_inflight: Arc::clone(&self.global_inflight),
            #[cfg(feature = "response-cache")]
            response_cache: self
                .runtime_bundle
                .as_ref()
                .and_then(|runtime| runtime.response_cache()),
        };
        let progress_config = StreamProgressConfig {
            backend_body_idle_timeout: self.backend_body_idle_timeout,
            backend_body_total_timeout: self.backend_body_total_timeout,
            max_response_body_bytes: self.max_response_body_bytes,
            unknown_length_response_prebuffer_bytes: self.unknown_length_response_prebuffer_bytes,
            client_body_idle_timeout: self.client_body_idle_timeout,
            alt_svc_value: self.alt_svc_value.clone(),
        };

        let socket = &self.socket;
        let metrics = Arc::clone(&self.metrics);
        let closed_connections = self.connection_registry.sweep(|connection| {
            let timeout = match connection.quic.timeout() {
                Some(timeout) => timeout,
                None => {
                    if connection.quic.is_closed() {
                        Self::release_connection_streams(connection, &metrics);
                        return true;
                    }
                    return false;
                }
            };

            if connection.last_activity.elapsed() >= timeout {
                connection.quic.on_timeout();
                // Do NOT reset last_activity here: only real packet I/O
                // resets it.  Resetting on timeout would prevent quiche
                // from receiving on_timeout() again during the drain
                // period, causing draining connections to linger.
                Self::flush_send(socket, send_buf, connection);
            }

            if connection.quic.is_closed() {
                Self::release_connection_streams(connection, &metrics);
                return true;
            }

            // Advance in-flight streams independent of inbound packets.
            Self::advance_connection_streams(
                socket,
                connection,
                send_buf,
                &shared_ctx,
                &exec_ctx,
                &progress_config,
                "timeout path",
            );
            false
        });

        self.metrics
            .ingress_observations()
            .add_downstream_connections_closed(closed_connections);
        self.refresh_active_connection_metric();
    }

    fn handle_timeout(socket: &UdpSocket, send_buf: &mut [u8], connection: &mut QuicConnection) {
        let timeout = match connection.quic.timeout() {
            Some(timeout) => timeout,
            None => return,
        };

        if connection.last_activity.elapsed() >= timeout {
            connection.quic.on_timeout();
            connection.last_activity = Instant::now();
            Self::flush_send(socket, send_buf, connection);
        }
    }

    fn advance_connection_streams(
        socket: &UdpSocket,
        connection: &mut QuicConnection,
        send_buf: &mut [u8],
        shared_ctx: &ForwardingSharedCtx<'_>,
        exec_ctx: &ForwardingExecutionCtx<'_>,
        progress_config: &StreamProgressConfig,
        context: &str,
    ) {
        let Some(mut h3) = connection.h3.take() else {
            return;
        };

        if let Err(e) = Self::advance_streams_non_blocking(
            &mut connection.streams,
            &mut connection.stream_id_scratch,
            &mut connection.quic,
            &mut h3,
            exec_ctx,
            shared_ctx,
            progress_config,
        ) {
            error!("advance_streams_non_blocking in {}: {:?}", context, e);
        }
        connection.h3 = Some(h3);
        Self::flush_send(socket, send_buf, connection);
    }

    fn release_connection_streams(connection: &mut QuicConnection, metrics: &Metrics) {
        for req in connection.streams.values_mut() {
            req.transition_to_terminal_with_cleanup(
                TerminalReason::Cancelled(CancellationReason::ConnectionClosed),
                metrics,
            );
        }
        connection.streams.clear();
    }
}

#[cfg(test)]
mod tests;
