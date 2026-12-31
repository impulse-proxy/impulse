use std::net::SocketAddr;

use super::*;

use impulse_config::runtime::RuntimeConfig;
use impulse_edge::RuntimeSupervisor;

#[test]
fn quic_connection_survives_client_source_migration_with_reuseport_shards() {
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

    let mut client_scid = [0u8; quiche::MAX_CONN_ID_LEN];
    rand::thread_rng().fill_bytes(&mut client_scid);
    let client_scid = quiche::ConnectionId::from_ref(&client_scid);
    let mut connection = quiche::connect(
        Some("localhost"),
        &client_scid,
        local_a,
        server_addr,
        &mut config,
    )
    .map_err(|error| format!("connect: {error:?}"))?;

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

    connection
        .migrate_source(local_b)
        .map_err(|error| format!("request source migration: {error:?}"))?;
    let migration_deadline = Instant::now() + Duration::from_secs(5);
    let mut path_validated = false;
    while !path_validated {
        loop {
            match connection.send(&mut out) {
                Ok((length, info)) => {
                    let socket = if info.from == local_b {
                        &client_b
                    } else {
                        &client_a
                    };
                    socket
                        .send_to(&out[..length], info.to)
                        .map_err(|error| format!("send migration packet: {error}"))?;
                }
                Err(quiche::Error::Done) => break,
                Err(error) => return Err(format!("send migration packet: {error:?}")),
            }
        }
        match client_b.recv_from(&mut input) {
            Ok((length, from)) => {
                connection
                    .recv(&mut input[..length], quiche::RecvInfo { from, to: local_b })
                    .map_err(|error| format!("receive migrated packet: {error:?}"))?;
                while let Some(event) = connection.path_event_next() {
                    if matches!(event, quiche::PathEvent::Validated(local, _) if local == local_b) {
                        path_validated = true;
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                connection.on_timeout()
            }
            Err(error) => return Err(format!("receive migrated packet: {error}")),
        }
        if connection.is_closed() {
            return Err("QUIC connection closed during migration".to_string());
        }
        if Instant::now() >= migration_deadline {
            return Err("QUIC path validation timed out after source migration".to_string());
        }
    }
    Ok(())
}
