use super::*;

impl impulse_http3_ingress::ConnectionAdmissionAdapter for Http3Service {
    fn draining(&self) -> bool {
        self.draining
    }

    fn admit_connection_plugins(
        &mut self,
        peer: std::net::SocketAddr,
    ) -> Result<(), impulse_http3_ingress::ConnectionAdmissionRejection> {
        #[cfg(not(feature = "connection-rate-limit"))]
        {
            let _ = peer;
            return Ok(());
        }

        #[cfg(feature = "connection-rate-limit")]
        {
            use impulse_http3_ingress::ConnectionAdmissionRejection;

            let generation = self.runtime_state.generation();
            let listener = self.listener_label.as_str();
            let plan = self
                .runtime_state
                .shared_state()
                .generation_state()
                .plugin_plans
                .connection();
            crate::runtime::connection::plugin::execute_listener_connection_plan(
                plan,
                generation,
                listener,
                Some(peer),
                self.metrics.current_worker_slot(),
                &self.metrics,
            )
            .map_err(|reason| match reason {
                impulse_plugins::ConnectionPluginRejection::GlobalRateLimit => {
                    ConnectionAdmissionRejection::GlobalRateLimit
                }
                impulse_plugins::ConnectionPluginRejection::SourceRateLimit => {
                    ConnectionAdmissionRejection::SourceRateLimit
                }
            })
        }
    }

    fn active_connections(&self) -> usize {
        self.connection_registry.len()
    }

    fn max_active_connections(&self) -> usize {
        self.max_active_connections
    }

    fn record_rejection(&self, reason: impulse_http3_ingress::ConnectionAdmissionRejection) {
        use impulse_http3_ingress::ConnectionAdmissionRejection;

        match reason {
            ConnectionAdmissionRejection::Draining => self
                .metrics
                .ingress_observations()
                .inc_ingress_draining_drop(),
            ConnectionAdmissionRejection::Unroutable => {
                self.metrics.ingress_observations().inc_ingress_unroutable();
            }
            ConnectionAdmissionRejection::GlobalRateLimit
            | ConnectionAdmissionRejection::SourceRateLimit => self
                .metrics
                .ingress_observations()
                .inc_ingress_rate_limited(),
            ConnectionAdmissionRejection::ConnectionCapacity => {
                self.metrics
                    .ingress_observations()
                    .inc_connection_cap_reject();
                self.metrics
                    .policy_observations()
                    .inc_overload_shed_reason(OverloadShedReason::ConnectionCap);
            }
        }
    }
}
fn is_benign_quic_close(err: &quiche::ConnectionError) -> bool {
    !err.is_app && err.error_code == 0 && err.reason.is_empty()
}

fn log_quic_connection_error(
    source: &str,
    peer: SocketAddr,
    trace_id: &str,
    err: &quiche::ConnectionError,
) {
    if is_benign_quic_close(err) {
        debug!(
            "QUIC {} close without error: peer={} trace_id={} is_app={} error_code={} reason_len={}",
            source,
            peer,
            trace_id,
            err.is_app,
            err.error_code,
            err.reason.len()
        );
        return;
    }

    if err.reason.is_empty() {
        error!(
            "QUIC {} error: peer={} trace_id={} is_app={} error_code={}",
            source, peer, trace_id, err.is_app, err.error_code
        );
    } else {
        error!(
            "QUIC {} error: peer={} trace_id={} is_app={} error_code={} reason={}",
            source,
            peer,
            trace_id,
            err.is_app,
            err.error_code,
            String::from_utf8_lossy(&err.reason)
        );
    }
}

pub(super) fn maybe_log_quic_connection_error(
    source: &str,
    peer: SocketAddr,
    trace_id: &str,
    err: &quiche::ConnectionError,
    last_logged: &mut Option<QuicConnectionErrorSnapshot>,
) {
    let snapshot = QuicConnectionErrorSnapshot {
        is_app: err.is_app,
        error_code: err.error_code,
        reason: err.reason.clone(),
    };

    if last_logged.as_ref() == Some(&snapshot) {
        return;
    }

    *last_logged = Some(snapshot);
    log_quic_connection_error(source, peer, trace_id, err);
}

impl Http3Service {
    pub(super) fn clear_connection_registry(&mut self) {
        let closed = self.connection_registry.clear();
        self.metrics
            .ingress_observations()
            .add_downstream_connections_closed(closed);
        self.refresh_active_connection_metric();
    }

    pub(super) fn acquire_connection_for_packet(
        &mut self,
        peer: std::net::SocketAddr,
        local_addr: std::net::SocketAddr,
        packet_type: quiche::Type,
        dcid: &[u8],
        has_token: bool,
    ) -> Option<(crate::runtime::connection::quic::QuicConnection, Arc<[u8]>)> {
        debug!("Looking up connection with DCID: {:?}", hex::encode(dcid));

        if let Some(connection) =
            self.connection_registry
                .take_existing_connection(dcid, peer, packet_type)
        {
            return Some(connection);
        }

        let created =
            self.take_or_create_connection(peer, local_addr, packet_type, dcid, has_token);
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
    }

    pub(super) fn discard_connection(
        &mut self,
        connection: &crate::runtime::connection::quic::QuicConnection,
    ) {
        self.metrics
            .ingress_observations()
            .inc_downstream_connection_closed();
        self.connection_registry
            .remove_connection_routes(connection);
        self.refresh_active_connection_metric();
    }

    pub(super) fn store_connection(
        &mut self,
        previous_primary: &Arc<[u8]>,
        connection: crate::runtime::connection::quic::QuicConnection,
    ) {
        let new_primary = self.connection_registry.store_connection(connection);
        debug!(
            "Storing connection with key: {:02x?} (previous: {:02x?})",
            new_primary, previous_primary
        );
        self.refresh_active_connection_metric();
    }

    pub(super) fn take_or_create_connection(
        &mut self,
        peer: std::net::SocketAddr,
        local_addr: std::net::SocketAddr,
        packet_type: quiche::Type,
        dcid: &[u8],
        has_token: bool,
    ) -> Option<(crate::runtime::connection::quic::QuicConnection, Arc<[u8]>)> {
        debug!(
            "Packet DCID (len={}): {:02x?}, type: {:?}, active connections: {}",
            dcid.len(),
            dcid,
            packet_type,
            self.connection_registry.len()
        );

        if let Err(err) = self.sync_runtime_bundle_if_needed() {
            error!(
                "Failed to reload QUIC TLS configuration for listener {}: {}",
                self.listener_label, err
            );
            self.metrics
                .ingress_observations()
                .inc_ingress_connection_create_failed();
            return None;
        }

        if let Err(reason) =
            impulse_http3_ingress::admit_initial_connection(self, peer, packet_type)
        {
            debug!("Rejecting new QUIC connection from {}: {:?}", peer, reason);
            return None;
        }

        if has_token {
            debug!("Received QUIC Initial with token; accepting fresh connection");
        }

        let mut scid_bytes = [0u8; DEFAULT_SCID_LEN_BYTES];
        rand::thread_rng().fill_bytes(&mut scid_bytes);

        let scid = quiche::ConnectionId::from_ref(&scid_bytes);

        let quic_connection =
            match quiche::accept(&scid, None, local_addr, peer, &mut self.quic_config) {
                Ok(conn) => conn,
                Err(e) => {
                    error!("quiche::accept failed: {:?}", e);
                    self.metrics
                        .ingress_observations()
                        .inc_ingress_connection_create_failed();
                    return None;
                }
            };

        let connection = crate::runtime::connection::quic::QuicConnection {
            quic: quic_connection,
            h3: None,
            h3_config: self.h3_config.clone(),
            streams: HashMap::new(),
            requests_seen: 0,
            peer_address: peer,
            last_activity: Instant::now(),
            primary_scid: Arc::from(&scid_bytes[..]),
            original_dcid: (packet_type == quiche::Type::Initial).then(|| Arc::from(dcid)),
            routing_scids: HashSet::from([Arc::from(&scid_bytes[..])]),
            packets_since_rotation: 0,
            last_scid_rotation: Instant::now(),
            tls_observed: false,
            tls_handshake_failure_recorded: false,
            tls_client_auth_failure_recorded: false,
            last_peer_error_snapshot: None,
            last_local_error_snapshot: None,
        };

        debug!(
            "Creating new connection with server SCID: {:02x?}",
            scid_bytes
        );
        self.metrics
            .ingress_observations()
            .inc_downstream_connection_accepted();
        Some((connection, Arc::from(&scid_bytes[..])))
    }

    pub(super) fn refresh_active_connection_metric(&self) {
        self.metrics
            .ingress_observations()
            .set_active_connections(self.connection_registry.len());
    }
}
