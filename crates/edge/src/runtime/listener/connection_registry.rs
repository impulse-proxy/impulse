use std::{
    collections::{HashMap, HashSet},
    net::SocketAddr,
    sync::Arc,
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
}

impl ConnectionRegistry {
    pub(crate) fn new() -> Self {
        Self {
            connections: HashMap::new(),
            cid_routes: HashMap::new(),
            peer_routes: HashMap::new(),
            cid_radix: CidRadix::new(),
        }
    }

    pub(crate) fn len(&self) -> usize {
        self.connections.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.connections.is_empty()
    }

    pub(crate) fn for_each_connection_mut(
        &mut self,
        mut operation: impl FnMut(&mut QuicConnection),
    ) {
        for connection in self.connections.values_mut() {
            operation(connection);
        }
    }

    pub(crate) fn has_active_streams(&self) -> bool {
        self.connections
            .values()
            .any(|connection| !connection.streams.is_empty())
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
        self.remove_peer_route(connection.peer_address, &primary);
        connection.peer_address = peer;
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
            self.remove_peer_route(connection.peer_address, &primary);
            connection.peer_address = peer;
            return Some((connection, primary));
        }

        self.remove_cid_route(dcid);
        None
    }

    fn take_connection_by_peer(&mut self, peer: SocketAddr) -> Option<(QuicConnection, Arc<[u8]>)> {
        let primary = self.peer_routes.get(&peer).cloned()?;
        if let Some(mut connection) = self.connections.remove(&primary) {
            self.remove_peer_route(connection.peer_address, &primary);
            connection.peer_address = peer;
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

    pub(crate) fn store_connection(&mut self, mut connection: QuicConnection) -> Arc<[u8]> {
        let primary = self.sync_connection_routes(&mut connection);
        self.set_peer_route(connection.peer_address, Arc::clone(&primary));
        self.connections.insert(Arc::clone(&primary), connection);
        primary
    }

    fn set_peer_route(&mut self, peer: SocketAddr, primary: Arc<[u8]>) {
        self.peer_routes.insert(peer, primary);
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

    pub(crate) fn clear(&mut self) -> usize {
        let count = self.connections.len();
        self.connections.clear();
        self.cid_routes.clear();
        self.peer_routes.clear();
        self.cid_radix.clear();
        count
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
pub(crate) fn resolve_primary_from_radix_prefix<T>(
    dcid: &[u8],
    connections: &HashMap<Arc<[u8]>, T>,
    cid_routes: &mut HashMap<Arc<[u8]>, Arc<[u8]>>,
    cid_radix: &mut CidRadix,
) -> Option<Arc<[u8]>> {
    let matched_cid = cid_radix.longest_prefix_match(dcid)?;

    if connections.contains_key(matched_cid.as_ref()) {
        return Some(matched_cid);
    }

    if let Some(primary) = cid_routes.get(matched_cid.as_ref()).cloned() {
        if connections.contains_key(primary.as_ref()) {
            return Some(primary);
        }
        cid_routes.remove(matched_cid.as_ref());
    }

    cid_radix.remove(matched_cid.as_ref());
    None
}

#[cfg(test)]
pub(crate) fn purge_connection_routes(
    cid_routes: &mut HashMap<Arc<[u8]>, Arc<[u8]>>,
    cid_radix: &mut CidRadix,
    peer_routes: &mut HashMap<SocketAddr, Arc<[u8]>>,
    primary_scid: &Arc<[u8]>,
    routing_scids: &HashSet<Arc<[u8]>>,
    peer_address: &SocketAddr,
) {
    cid_radix.remove(primary_scid.as_ref());
    cid_routes.remove(primary_scid.as_ref());
    for cid in routing_scids {
        cid_radix.remove(cid.as_ref());
        cid_routes.remove(cid.as_ref());
    }
    peer_routes.remove(peer_address);
}

#[cfg(test)]
pub(crate) struct ConnectionRoutes {
    pub primary_scid: Arc<[u8]>,
    pub routing_scids: HashSet<Arc<[u8]>>,
    pub peer_address: SocketAddr,
}

#[cfg(test)]
impl From<&QuicConnection> for ConnectionRoutes {
    fn from(connection: &QuicConnection) -> Self {
        Self {
            primary_scid: Arc::clone(&connection.primary_scid),
            routing_scids: connection.routing_scids.clone(),
            peer_address: connection.peer_address,
        }
    }
}

#[cfg(test)]
pub(crate) fn sweep_closed_connections<C, F>(
    connections: &mut HashMap<Arc<[u8]>, C>,
    cid_routes: &mut HashMap<Arc<[u8]>, Arc<[u8]>>,
    cid_radix: &mut CidRadix,
    peer_routes: &mut HashMap<SocketAddr, Arc<[u8]>>,
    to_remove: Vec<Arc<[u8]>>,
    routes_of: F,
) -> usize
where
    F: Fn(&C) -> ConnectionRoutes,
{
    let mut removed = 0;
    for scid in to_remove {
        if let Some(connection) = connections.remove(&scid) {
            removed += 1;
            let routes = routes_of(&connection);
            purge_connection_routes(
                cid_routes,
                cid_radix,
                peer_routes,
                &routes.primary_scid,
                &routes.routing_scids,
                &routes.peer_address,
            );
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use std::{collections::HashSet, sync::Arc};

    use super::{add_early_data_dcid_route, uses_peer_route_fallback};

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
