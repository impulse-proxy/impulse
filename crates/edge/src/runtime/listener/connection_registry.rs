use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
};

use log::debug;

use crate::{
    cid_radix::CidRadix, constants::MIN_SCID_LEN_BYTES, runtime::connection::quic::QuicConnection,
};

pub(crate) struct ConnectionRegistry {
    connections: HashMap<Arc<[u8]>, QuicConnection>,
    cid_routes: HashMap<Arc<[u8]>, Arc<[u8]>>,
    peer_routes: HashMap<SocketAddr, Arc<[u8]>>,
    cid_radix: CidRadix,
    active_stream_count: Arc<AtomicUsize>,
}

impl ConnectionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            connections: HashMap::new(),
            cid_routes: HashMap::new(),
            peer_routes: HashMap::new(),
            cid_radix: CidRadix::new(),
            active_stream_count: Arc::new(AtomicUsize::new(0)),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.connections.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    pub(crate) fn new_streams<S>(&self) -> impulse_http3_ingress::ActiveStreams<S> {
        impulse_http3_ingress::ActiveStreams::with_counter(Arc::clone(&self.active_stream_count))
    }

    pub(crate) fn has_active_streams(&self) -> bool {
        self.active_stream_count.load(Ordering::Relaxed) != 0
    }

    pub(crate) fn take_existing_connection(
        &mut self,
        dcid: &[u8],
        peer: SocketAddr,
        packet_type: quiche::Type,
    ) -> Option<(QuicConnection, Arc<[u8]>)> {
        if let Some(connection) = self.take_registered_connection(dcid, peer) {
            debug!("Found existing connection for {}", peer);
            return Some(connection);
        }

        if let Some(connection) = self.take_connection_by_alias(dcid, peer) {
            return Some(connection);
        }

        if uses_peer_route_fallback(packet_type) {
            return self.take_connection_by_peer(peer);
        }

        None
    }

    fn take_registered_connection(
        &mut self,
        dcid: &[u8],
        peer: SocketAddr,
    ) -> Option<(QuicConnection, Arc<[u8]>)> {
        let mut connection = self.connections.remove(dcid)?;
        debug!("Found existing connection for DCID: {:02x?}", dcid);
        let primary = Arc::clone(&connection.primary_scid);
        if connection.peer_address != peer {
            self.remove_peer_route(connection.peer_address, &primary);
            connection.peer_address = peer;
        }
        Some((connection, primary))
    }

    fn take_connection_by_alias(
        &mut self,
        dcid: &[u8],
        peer: SocketAddr,
    ) -> Option<(QuicConnection, Arc<[u8]>)> {
        let primary = if let Some(primary) = self.cid_routes.get(dcid).cloned() {
            primary
        } else if dcid.len() > MIN_SCID_LEN_BYTES {
            self.resolve_primary_from_radix_prefix(dcid)?
        } else {
            return None;
        };

        debug!(
            "Found connection via SCID alias/prefix {} -> {}",
            hex::encode(dcid),
            hex::encode(&primary)
        );
        if let Some(mut connection) = self.connections.remove(&primary) {
            if connection.peer_address != peer {
                self.remove_peer_route(connection.peer_address, &primary);
                connection.peer_address = peer;
            }
            return Some((connection, primary));
        }

        self.remove_cid_route(dcid);
        None
    }

    fn take_connection_by_peer(&mut self, peer: SocketAddr) -> Option<(QuicConnection, Arc<[u8]>)> {
        let primary = self.peer_routes.get(&peer).cloned()?;
        if let Some(mut connection) = self.connections.remove(&primary) {
            if connection.peer_address != peer {
                self.remove_peer_route(connection.peer_address, &primary);
                connection.peer_address = peer;
            }
            debug!(
                "Found existing connection via peer map {} -> {}",
                peer,
                hex::encode(&primary)
            );
            return Some((connection, primary));
        }

        self.remove_peer_route(peer, &primary);
        None
    }

    pub(crate) fn register_connection(&mut self, mut connection: QuicConnection) -> Arc<[u8]> {
        connection
            .streams
            .set_counter(Arc::clone(&self.active_stream_count));
        let primary = self.sync_connection_routes(&mut connection);
        self.set_peer_route(connection.peer_address, Arc::clone(&primary));
        self.connections.insert(Arc::clone(&primary), connection);
        primary
    }

    fn set_peer_route(&mut self, peer: SocketAddr, primary: Arc<[u8]>) -> bool {
        if self
            .peer_routes
            .get(&peer)
            .is_some_and(|current| current.as_ref() == primary.as_ref())
        {
            return false;
        }
        self.peer_routes.insert(peer, primary);
        true
    }

    fn remove_peer_route(&mut self, peer: SocketAddr, primary: &[u8]) {
        if self
            .peer_routes
            .get(&peer)
            .is_some_and(|routed_primary| routed_primary.as_ref() == primary)
        {
            self.peer_routes.remove(&peer);
        }
    }

    fn remove_cid_route(&mut self, cid: &[u8]) {
        self.cid_routes.remove(cid);
        self.cid_radix.remove(cid);
    }

    pub(crate) fn remove_connection_routes(&mut self, connection: &QuicConnection) {
        self.remove_cid_route(connection.primary_scid.as_ref());
        for cid in &connection.routing_scids {
            self.remove_cid_route(cid.as_ref());
        }
        self.remove_peer_route(connection.peer_address, &connection.primary_scid);
    }

    fn sync_connection_routes(&mut self, connection: &mut QuicConnection) -> Arc<[u8]> {
        if routing_ids_unchanged(connection) {
            return Arc::clone(&connection.primary_scid);
        }

        let mut active_scids: HashSet<Arc<[u8]>> = connection
            .quic
            .source_ids()
            .map(|cid| Arc::from(cid.as_ref()))
            .collect();

        if active_scids.is_empty() {
            active_scids.insert(Arc::clone(&connection.primary_scid));
        }

        add_early_data_dcid_route(
            &mut active_scids,
            connection.original_dcid.as_ref(),
            connection.quic.is_established(),
        );

        let active_source_id: Arc<[u8]> = Arc::from(connection.quic.source_id().as_ref());
        let primary = if active_scids.contains(&active_source_id) {
            active_source_id
        } else if active_scids.contains(&connection.primary_scid) {
            Arc::clone(&connection.primary_scid)
        } else {
            active_scids
                .iter()
                .min_by(|left, right| left.as_ref().cmp(right.as_ref()))
                .cloned()
                .unwrap_or_else(|| Arc::clone(&connection.primary_scid))
        };

        let retired_scids: Vec<Arc<[u8]>> = connection
            .routing_scids
            .difference(&active_scids)
            .cloned()
            .collect();

        for cid in &active_scids {
            self.cid_radix.insert(Arc::clone(cid));
        }
        for cid in &connection.routing_scids {
            self.cid_routes.remove(cid.as_ref());
        }
        for cid in &active_scids {
            if *cid != primary {
                self.cid_routes
                    .insert(Arc::clone(cid), Arc::clone(&primary));
            }
        }
        for retired in retired_scids {
            self.cid_radix.remove(retired.as_ref());
        }

        connection.routing_scids = active_scids;
        connection.primary_scid = Arc::clone(&primary);
        primary
    }

    fn resolve_primary_from_radix_prefix(&mut self, dcid: &[u8]) -> Option<Arc<[u8]>> {
        let matched_cid = self.cid_radix.longest_prefix_match(dcid)?;

        if self.connections.contains_key(matched_cid.as_ref()) {
            return Some(matched_cid);
        }

        if let Some(primary) = self.cid_routes.get(matched_cid.as_ref()).cloned() {
            if self.connections.contains_key(primary.as_ref()) {
                return Some(primary);
            }
            self.remove_cid_route(matched_cid.as_ref());
            return None;
        }

        self.remove_cid_route(matched_cid.as_ref());
        None
    }

    pub(crate) fn sweep(
        &mut self,
        mut should_remove: impl FnMut(&mut QuicConnection) -> bool,
    ) -> usize {
        let mut to_remove = Vec::new();
        for (primary_scid, connection) in &mut self.connections {
            if should_remove(connection) {
                to_remove.push(Arc::clone(primary_scid));
            }
        }

        let mut removed = 0;
        for primary_scid in to_remove {
            if let Some(connection) = self.connections.remove(&primary_scid) {
                removed += 1;
                self.remove_connection_routes(&connection);
            }
        }
        removed
    }

    pub(crate) fn shutdown(
        &mut self,
        mut close_connection: impl FnMut(&mut QuicConnection),
    ) -> usize {
        for connection in self.connections.values_mut() {
            close_connection(connection);
        }

        let count = self.connections.len();
        self.connections.clear();
        self.cid_routes.clear();
        self.peer_routes.clear();
        self.cid_radix.clear();
        count
    }
}

fn routing_ids_unchanged(connection: &QuicConnection) -> bool {
    let mut active_scid_count = 0;
    let original_dcid = connection.original_dcid.as_deref();
    let mut original_dcid_is_active = false;
    for source_id in connection.quic.source_ids() {
        active_scid_count += 1;
        let source_id = source_id.as_ref();
        if !connection.routing_scids.contains(source_id) {
            return false;
        }
        original_dcid_is_active |= Some(source_id) == original_dcid;
    }

    if active_scid_count == 0 {
        active_scid_count = 1;
        let primary = connection.primary_scid.as_ref();
        if !connection.routing_scids.contains(primary) {
            return false;
        }
        original_dcid_is_active = Some(primary) == original_dcid;
    }

    if !connection.quic.is_established()
        && let Some(original_dcid) = original_dcid
        && !original_dcid_is_active
    {
        active_scid_count += 1;
        if !connection.routing_scids.contains(original_dcid) {
            return false;
        }
    }

    if active_scid_count != connection.routing_scids.len() {
        return false;
    }

    let active_source_id = connection.quic.source_id();
    let active_source_id = active_source_id.as_ref();
    if connection.routing_scids.contains(active_source_id) {
        return active_source_id == connection.primary_scid.as_ref();
    }

    connection
        .routing_scids
        .contains(connection.primary_scid.as_ref())
}

#[cfg(feature = "bench-support")]
pub fn benchmark_round_trip() -> impl FnMut() -> usize {
    use std::{net::SocketAddr, sync::Arc, time::Instant};

    let local: SocketAddr = "127.0.0.1:443".parse().expect("local address");
    let peer: SocketAddr = "127.0.0.1:50000".parse().expect("peer address");
    let scid = [1_u8, 2, 3, 4, 5, 6, 7, 8];
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("QUIC config");
    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .expect("HTTP/3 ALPN");
    let quic = quiche::accept(
        &quiche::ConnectionId::from_ref(&scid),
        None,
        local,
        peer,
        &mut config,
    )
    .expect("QUIC connection");
    let primary: Arc<[u8]> = Arc::from(scid.as_slice());
    let connection = QuicConnection {
        connection_capacity_permit: None,
        quic,
        h3: None,
        h3_config: Arc::new(quiche::h3::Config::new().expect("HTTP/3 config")),
        streams: impulse_http3_ingress::ActiveStreams::new(),
        stream_id_scratch: Vec::new(),
        requests_seen: 0,
        peer_address: peer,
        last_activity: Instant::now(),
        primary_scid: Arc::clone(&primary),
        original_dcid: None,
        routing_scids: HashSet::from([Arc::clone(&primary)]),
        packets_since_rotation: 0,
        last_scid_rotation: Instant::now(),
        tls_observed: false,
        tls_handshake_failure_recorded: false,
        tls_client_auth_failure_recorded: false,
        last_peer_error_snapshot: None,
        last_local_error_snapshot: None,
    };
    let mut registry = ConnectionRegistry::new();
    registry.register_connection(connection);
    let dcid = primary.to_vec();

    move || {
        let (connection, _) = registry
            .take_existing_connection(&dcid, peer, quiche::Type::Short)
            .expect("registered connection");
        registry.register_connection(connection).len()
    }
}

fn uses_peer_route_fallback(packet_type: quiche::Type) -> bool {
    packet_type == quiche::Type::Short
}

fn add_early_data_dcid_route(
    active_scids: &mut HashSet<Arc<[u8]>>,
    original_dcid: Option<&Arc<[u8]>>,
    handshake_complete: bool,
) {
    if !handshake_complete && let Some(original_dcid) = original_dcid {
        active_scids.insert(Arc::clone(original_dcid));
    }
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, net::SocketAddr, sync::Arc, time::Instant};

    use super::{ConnectionRegistry, add_early_data_dcid_route, uses_peer_route_fallback};
    use crate::runtime::connection::quic::QuicConnection;

    #[test]
    fn active_stream_count_tracks_all_registry_stream_maps() {
        let registry = ConnectionRegistry::new();
        let mut first = registry.new_streams::<()>();
        let mut second = registry.new_streams::<()>();

        assert!(!registry.has_active_streams());
        first.insert(1, ());
        second.insert(2, ());
        assert!(registry.has_active_streams());

        first.remove(&1);
        assert!(registry.has_active_streams());
        second.clear();
        assert!(!registry.has_active_streams());

        first.insert(3, ());
        drop(first);
        assert!(!registry.has_active_streams());
    }

    fn test_connection(active_connection_id_limit: u64) -> (QuicConnection, SocketAddr, Arc<[u8]>) {
        let local: SocketAddr = "127.0.0.1:443".parse().expect("local address");
        let peer: SocketAddr = "127.0.0.1:50000".parse().expect("peer address");
        let scid = [1_u8, 2, 3, 4, 5, 6, 7, 8];
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("QUIC config");
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .expect("HTTP/3 ALPN");
        config.set_active_connection_id_limit(active_connection_id_limit);
        let quic = quiche::accept(
            &quiche::ConnectionId::from_ref(&scid),
            None,
            local,
            peer,
            &mut config,
        )
        .expect("QUIC connection");
        let primary: Arc<[u8]> = Arc::from(scid.as_slice());
        let connection = QuicConnection {
            connection_capacity_permit: None,
            quic,
            h3: None,
            h3_config: Arc::new(quiche::h3::Config::new().expect("HTTP/3 config")),
            streams: impulse_http3_ingress::ActiveStreams::new(),
            stream_id_scratch: Vec::new(),
            requests_seen: 0,
            peer_address: peer,
            last_activity: Instant::now(),
            primary_scid: Arc::clone(&primary),
            original_dcid: None,
            routing_scids: HashSet::from([Arc::clone(&primary)]),
            packets_since_rotation: 0,
            last_scid_rotation: Instant::now(),
            tls_observed: false,
            tls_handshake_failure_recorded: false,
            tls_client_auth_failure_recorded: false,
            last_peer_error_snapshot: None,
            last_local_error_snapshot: None,
        };
        (connection, peer, primary)
    }

    #[test]
    fn stable_peer_route_skips_reinsertion() {
        let peer: SocketAddr = "127.0.0.1:443".parse().expect("peer address");
        let primary: Arc<[u8]> = Arc::from([1, 2, 3, 4]);
        let mut registry = ConnectionRegistry::new();

        assert!(registry.set_peer_route(peer, Arc::clone(&primary)));
        assert!(!registry.set_peer_route(peer, Arc::clone(&primary)));
        assert_eq!(registry.peer_routes.get(&peer), Some(&primary));
    }

    #[test]
    fn rotated_scid_alias_and_prefix_still_route_to_connection() {
        let (mut connection, peer, primary) = test_connection(4);
        let alias = [9_u8, 8, 7, 6, 5, 4, 3, 2];
        connection
            .quic
            .new_scid(&quiche::ConnectionId::from_ref(&alias), 1, true)
            .expect("issue rotated SCID");
        let alias: Arc<[u8]> = Arc::from(alias.as_slice());
        let mut registry = ConnectionRegistry::new();

        registry.register_connection(connection);
        assert_eq!(registry.cid_routes.get(&alias), Some(&primary));

        let mut prefixed_dcid = alias.to_vec();
        prefixed_dcid.extend_from_slice(&[0xaa, 0xbb]);
        let (connection, routed_primary) = registry
            .take_existing_connection(&prefixed_dcid, peer, quiche::Type::Short)
            .expect("route longer DCID through rotated SCID prefix");
        assert_eq!(routed_primary, primary);
        registry.register_connection(connection);
        assert!(registry.connections.contains_key(primary.as_ref()));
        assert_eq!(registry.cid_routes.get(&alias), Some(&primary));
    }

    #[test]
    fn retired_scid_is_removed_while_new_scids_remain_routable() {
        let (mut connection, _peer, primary) = test_connection(4);
        let retired: Arc<[u8]> = Arc::from([9_u8, 8, 7, 6, 5, 4, 3, 2]);
        connection.routing_scids.insert(Arc::clone(&retired));
        let mut registry = ConnectionRegistry::new();
        registry
            .cid_routes
            .insert(Arc::clone(&retired), Arc::clone(&primary));
        registry.cid_radix.insert(Arc::clone(&retired));
        registry.register_connection(connection);

        assert!(!registry.cid_routes.contains_key(retired.as_ref()));
        assert!(registry.cid_radix.longest_prefix_match(&retired).is_none());
        assert!(registry.connections.contains_key(primary.as_ref()));
        assert!(
            registry
                .cid_radix
                .longest_prefix_match(primary.as_ref())
                .is_some()
        );
    }

    #[test]
    fn active_rotated_scid_remains_routable_after_other_scid_retirement() {
        let (mut connection, peer, primary) = test_connection(4);
        let active: [u8; 8] = [8, 7, 6, 5, 4, 3, 2, 1];
        let active: Arc<[u8]> = Arc::from(active.as_slice());
        connection
            .quic
            .new_scid(&quiche::ConnectionId::from_ref(active.as_ref()), 1, true)
            .expect("issue active SCID");
        let retired: Arc<[u8]> = Arc::from([9_u8, 8, 7, 6, 5, 4, 3, 2]);
        connection.routing_scids.insert(Arc::clone(&retired));
        let mut registry = ConnectionRegistry::new();
        registry
            .cid_routes
            .insert(Arc::clone(&retired), Arc::clone(&primary));
        registry.cid_radix.insert(Arc::clone(&retired));
        registry.register_connection(connection);

        assert!(!registry.cid_routes.contains_key(retired.as_ref()));
        assert!(registry.cid_routes.contains_key(active.as_ref()));
        let (connection, routed_primary) = registry
            .take_existing_connection(active.as_ref(), peer, quiche::Type::Short)
            .expect("remaining active SCID routes after retirement");
        registry.register_connection(connection);
        assert!(registry.connections.contains_key(routed_primary.as_ref()));
    }

    #[test]
    fn peer_route_fallback_only_applies_to_short_header_packets() {
        assert!(uses_peer_route_fallback(quiche::Type::Short));
        assert!(!uses_peer_route_fallback(quiche::Type::Initial));
        assert!(!uses_peer_route_fallback(quiche::Type::ZeroRTT));
    }

    #[test]
    fn original_dcid_is_routable_only_until_handshake_completes() {
        let original_dcid: Arc<[u8]> = Arc::from([1, 2, 3, 4]);
        let mut active_scids = HashSet::new();

        add_early_data_dcid_route(&mut active_scids, Some(&original_dcid), false);
        assert!(active_scids.contains(&original_dcid));

        active_scids.clear();
        add_early_data_dcid_route(&mut active_scids, Some(&original_dcid), true);
        assert!(!active_scids.contains(&original_dcid));
    }
}
