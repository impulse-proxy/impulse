use std::net::SocketAddr;

use super::*;

use impulse_config::runtime::RuntimeConfig;
use impulse_edge::RuntimeSupervisor;

#[test]
fn quic_connection_with_tagged_initial_dcid_survives_migration_with_reuseport_shards() {
    if !local_listener_bind_available() {
        return;
    }

    let dir = tempdir().expect("temporary test directory");
    let (cert, key) = write_test_certs(&dir);
    let reservation = UdpSocket::bind("127.0.0.1:0").expect("reserve listener port");
    let port = reservation.local_addr().expect("reserved address").port();
    drop(reservation);

    let mut config = make_config(port.into(), cert, key, "127.0.0.1:1".to_string());
    config.performance.worker_threads = 10;
    config.performance.worker_threads_explicit = true;
    config.performance.packet_shards_per_worker = 2;
    config.performance.reuseport = true;

    let runtime_config = RuntimeConfig::from_config(&config).expect("runtime config");
    let http3_workers = runtime_config
        .policies
        .transport
        .topology
        .http3_worker_count();
    assert!(
        http3_workers >= 2,
        "test needs multiple SO_REUSEPORT sockets"
    );

    let rt = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .expect("test runtime");
    RuntimeSupervisor::configure_async_runtime(2, false);

    rt.block_on(async {
        let supervisor = RuntimeSupervisor::start(
            dir.path()
                .join("impulse.yaml")
                .to_string_lossy()
                .into_owned(),
            config.log.clone(),
            &runtime_config,
        )
        .expect("start runtime supervisor");
        let shutdown = AtomicBool::new(false);
        let services = supervisor
            .start_services(&runtime_config, 1, &shutdown)
            .await
            .expect("start HTTP/3 worker groups");
        assert!(services.startup_succeeded(), "listener startup failed");

        let addr = SocketAddr::from(([127, 0, 0, 1], port));
        let migration = tokio::task::spawn_blocking(move || migrate_quic_client(addr))
            .await
            .expect("migration task");
        let worker_failed = supervisor.shutdown_services(services).await;
        assert!(!worker_failed, "HTTP/3 workers failed during shutdown");
        migration.expect("QUIC client source migration")
    });
}

fn migrate_quic_client(server_addr: SocketAddr) -> Result<(), String> {
    let client_a = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let client_b = UdpSocket::bind("127.0.0.1:0").map_err(|error| error.to_string())?;
    let local_a = client_a.local_addr().map_err(|error| error.to_string())?;
    let local_b = client_b.local_addr().map_err(|error| error.to_string())?;
    client_a
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;
    client_b
        .set_read_timeout(Some(Duration::from_millis(100)))
        .map_err(|error| error.to_string())?;

    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)
        .map_err(|error| format!("client config: {error:?}"))?;
    config.verify_peer(false);
    config
        .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
        .map_err(|error| format!("client ALPN: {error:?}"))?;
    config.set_active_connection_id_limit(8);
    config.set_max_idle_timeout(QUIC_IDLE_TIMEOUT_MS);
    config.set_max_recv_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_max_send_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_initial_max_data(QUIC_INITIAL_MAX_DATA);
    config.set_initial_max_stream_data_bidi_local(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_bidi_remote(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_uni(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_streams_bidi(QUIC_INITIAL_MAX_STREAMS_BIDI);
    config.set_initial_max_streams_uni(QUIC_INITIAL_MAX_STREAMS_UNI);

    let mut connection = connect_with_tagged_initial_dcid(local_a, server_addr, &mut config)?;

    let mut out = [0; MAX_UDP_PAYLOAD_BYTES];
    let mut input = [0; MAX_DATAGRAM_SIZE_BYTES];
    let handshake_deadline = Instant::now() + Duration::from_secs(5);
    while !connection.is_established() {
        loop {
            match connection.send(&mut out) {
                Ok((length, info)) => {
                    client_a
                        .send_to(&out[..length], info.to)
                        .map_err(|error| format!("send handshake: {error}"))?;
                }
                Err(quiche::Error::Done) => break,
                Err(error) => return Err(format!("send handshake: {error:?}")),
            }
        }
        match client_a.recv_from(&mut input) {
            Ok((length, from)) => {
                connection
                    .recv(&mut input[..length], quiche::RecvInfo { from, to: local_a })
                    .map_err(|error| format!("receive handshake: {error:?}"))?;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                connection.on_timeout()
            }
            Err(error) => return Err(format!("receive handshake: {error}")),
        }
        if Instant::now() >= handshake_deadline {
            return Err("QUIC handshake timed out".to_string());
        }
    }

    let sockets = [(local_a, &client_a), (local_b, &client_b)];

    // Migration needs spare connection IDs on both sides. The client supplies its own, and the
    // server issues one after enough post-handshake packets, so keep sending ack-eliciting
    // packets until it has.
    let mut spare_cid = [0u8; quiche::MAX_CONN_ID_LEN];
    rand::thread_rng().fill_bytes(&mut spare_cid);
    connection
        .new_scid(&quiche::ConnectionId::from_ref(&spare_cid), 7, true)
        .map_err(|error| format!("client new_scid: {error:?}"))?;
    let spare_cid_deadline = Instant::now() + Duration::from_secs(5);
    while connection.available_dcids() == 0 {
        if Instant::now() >= spare_cid_deadline {
            return Err("server did not issue a spare connection ID".to_string());
        }
        connection
            .send_ack_eliciting()
            .map_err(|error| format!("send ping: {error:?}"))?;
        exchange(&mut connection, &sockets, &mut out, &mut input)?;
    }

    // The server must answer a PATH_CHALLENGE that arrives from the new source address, which
    // only happens if that packet is routed to the worker that owns the connection.
    connection
        .probe_path(local_b, server_addr)
        .map_err(|error| format!("probe new path: {error:?}"))?;
    let probe_deadline = Instant::now() + Duration::from_secs(5);
    let mut path_validated = false;
    while !path_validated {
        if Instant::now() >= probe_deadline {
            return Err("QUIC path validation timed out for the new source address".to_string());
        }
        exchange(&mut connection, &sockets, &mut out, &mut input)?;
        while let Some(event) = connection.path_event_next() {
            if matches!(event, quiche::PathEvent::Validated(local, _) if local == local_b) {
                path_validated = true;
            }
        }
    }

    connection
        .migrate_source(local_b)
        .map_err(|error| format!("request source migration: {error:?}"))?;
    let received_before = packets_received_on(&connection, local_b);
    let traffic_deadline = Instant::now() + Duration::from_secs(5);
    while packets_received_on(&connection, local_b) <= received_before {
        if Instant::now() >= traffic_deadline {
            return Err("no server traffic arrived on the migrated path".to_string());
        }
        connection
            .send_ack_eliciting()
            .map_err(|error| format!("send ping on migrated path: {error:?}"))?;
        exchange(&mut connection, &sockets, &mut out, &mut input)?;
    }
    if !connection.is_established() || connection.is_closed() {
        return Err("QUIC connection did not survive migration".to_string());
    }
    Ok(())
}

fn connect_with_tagged_initial_dcid(
    local_addr: SocketAddr,
    server_addr: SocketAddr,
    config: &mut quiche::Config,
) -> Result<quiche::Connection, String> {
    for _ in 0..4096 {
        let mut client_scid = [0u8; quiche::MAX_CONN_ID_LEN];
        rand::thread_rng().fill_bytes(&mut client_scid);
        let client_scid = quiche::ConnectionId::from_ref(&client_scid);
        let connection = quiche::connect(
            Some("localhost"),
            &client_scid,
            local_addr,
            server_addr,
            config,
        )
        .map_err(|error| format!("connect: {error:?}"))?;
        if connection.destination_id().as_ref().first() == Some(&0xf3) {
            return Ok(connection);
        }
    }
    Err("could not generate a client Initial DCID beginning with 0xf3".to_string())
}

fn packets_received_on(connection: &quiche::Connection, local: SocketAddr) -> usize {
    connection
        .path_stats()
        .filter(|stats| stats.local_addr == local)
        .map(|stats| stats.recv)
        .sum()
}

/// Flushes pending client packets from the socket matching each packet's source address, then
/// reads at most one datagram from each socket (or fires the connection timer if none arrive).
fn exchange(
    connection: &mut quiche::Connection,
    sockets: &[(SocketAddr, &UdpSocket); 2],
    out: &mut [u8],
    input: &mut [u8],
) -> Result<(), String> {
    loop {
        match connection.send(out) {
            Ok((length, info)) => {
                let socket = sockets
                    .iter()
                    .find(|(local, _)| *local == info.from)
                    .map_or(sockets[0].1, |(_, socket)| *socket);
                socket
                    .send_to(&out[..length], info.to)
                    .map_err(|error| format!("send packet: {error}"))?;
            }
            Err(quiche::Error::Done) => break,
            Err(error) => return Err(format!("send packet: {error:?}")),
        }
    }
    let mut received = false;
    for (local, socket) in sockets {
        match socket.recv_from(input) {
            Ok((length, from)) => {
                connection
                    .recv(&mut input[..length], quiche::RecvInfo { from, to: *local })
                    .map_err(|error| format!("receive packet: {error:?}"))?;
                received = true;
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => return Err(format!("receive packet: {error}")),
        }
    }
    if !received {
        connection.on_timeout();
    }
    if connection.is_closed() {
        return Err("QUIC connection closed".to_string());
    }
    Ok(())
}
