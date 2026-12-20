use std::{
    net::{SocketAddr, UdpSocket},
    process::{Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

struct NoResponseServer {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    requests: Arc<AtomicUsize>,
    task: Option<thread::JoinHandle<()>>,
    // Keeps the generated certificate files alive until the server stops.
    _certs: tempfile::TempDir,
}

/// Writes a throwaway self-signed certificate so the test does not depend on
/// files that exist only in a developer checkout (`certs/` is not tracked).
fn write_test_certificate(dir: &std::path::Path) -> (String, String) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("generate test certificate");
    let cert_path = dir.join("cert.pem");
    let key_path = dir.join("key.pem");
    std::fs::write(
        &cert_path,
        cert.serialize_pem().expect("serialize certificate"),
    )
    .expect("write certificate");
    std::fs::write(&key_path, cert.serialize_private_key_pem()).expect("write private key");
    (
        cert_path.to_string_lossy().into_owned(),
        key_path.to_string_lossy().into_owned(),
    )
}

impl NoResponseServer {
    fn start(respond_with_fin: bool) -> Self {
        let socket = UdpSocket::bind("127.0.0.1:0").expect("bind test server");
        socket
            .set_read_timeout(Some(Duration::from_millis(5)))
            .expect("set server read timeout");
        let addr = socket.local_addr().expect("server address");
        let certs = tempfile::tempdir().expect("create certificate directory");
        let (cert_path, key_path) = write_test_certificate(certs.path());
        let stop = Arc::new(AtomicBool::new(false));
        let requests = Arc::new(AtomicUsize::new(0));
        let server_stop = Arc::clone(&stop);
        let server_requests = Arc::clone(&requests);
        let task = thread::spawn(move || {
            let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("server config");
            config
                .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
                .expect("set HTTP/3 ALPN");
            config
                .load_cert_chain_from_pem_file(&cert_path)
                .expect("load test certificate");
            config
                .load_priv_key_from_pem_file(&key_path)
                .expect("load test key");
            config.set_max_idle_timeout(10_000);
            config.set_initial_max_data(10_000_000);
            config.set_initial_max_stream_data_bidi_local(1_000_000);
            config.set_initial_max_stream_data_bidi_remote(1_000_000);
            config.set_initial_max_stream_data_uni(1_000_000);
            config.set_initial_max_streams_bidi(1);
            config.set_initial_max_streams_uni(100);

            let h3_config = quiche::h3::Config::new().expect("HTTP/3 config");
            let mut conn = None;
            let mut h3_conn = None;
            let mut input = [0u8; 65_535];
            let mut output = [0u8; 65_535];

            while !server_stop.load(Ordering::Relaxed) {
                match socket.recv_from(&mut input) {
                    Ok((len, peer)) => {
                        if conn.is_none() {
                            let Ok(header) = quiche::Header::from_slice(
                                &mut input[..len],
                                quiche::MAX_CONN_ID_LEN,
                            ) else {
                                continue;
                            };
                            let scid = quiche::ConnectionId::from_ref(b"test-scid");
                            let Ok(server_conn) =
                                quiche::accept(&scid, Some(&header.dcid), addr, peer, &mut config)
                            else {
                                continue;
                            };
                            conn = Some(server_conn);
                        }

                        let server_conn = conn.as_mut().expect("connection initialized");
                        let recv_info = quiche::RecvInfo {
                            from: peer,
                            to: addr,
                        };
                        if server_conn.recv(&mut input[..len], recv_info).is_err() {
                            continue;
                        }
                        if h3_conn.is_none()
                            && (server_conn.is_established() || server_conn.is_in_early_data())
                        {
                            h3_conn =
                                quiche::h3::Connection::with_transport(server_conn, &h3_config)
                                    .map(|h3| h3)
                                    .ok();
                        }
                        if let Some(h3) = h3_conn.as_mut() {
                            loop {
                                match h3.poll(server_conn) {
                                    Ok((stream_id, quiche::h3::Event::Headers { .. })) => {
                                        server_requests.fetch_add(1, Ordering::Relaxed);
                                        let headers = [quiche::h3::Header::new(b":status", b"200")];
                                        if h3
                                            .send_response(
                                                server_conn,
                                                stream_id,
                                                &headers,
                                                respond_with_fin,
                                            )
                                            .is_err()
                                        {
                                            break;
                                        }
                                    }
                                    Ok((_stream_id, quiche::h3::Event::Data)) => {}
                                    Ok(_) => {}
                                    Err(quiche::h3::Error::Done) => break,
                                    Err(_) => break,
                                }
                            }
                        }
                        // Surface STOP_SENDING so quiche can collect the stream and return quota.
                        for stream_id in server_conn.writable().collect::<Vec<_>>() {
                            let _ = server_conn.stream_capacity(stream_id);
                        }
                    }
                    Err(error)
                        if matches!(
                            error.kind(),
                            std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                        ) => {}
                    Err(_) => break,
                }

                if let Some(server_conn) = conn.as_mut() {
                    loop {
                        match server_conn.send(&mut output) {
                            Ok((written, info)) => {
                                if socket.send_to(&output[..written], info.to).is_err() {
                                    break;
                                }
                            }
                            Err(quiche::Error::Done) => break,
                            Err(_) => break,
                        }
                    }
                }
            }
        });

        Self {
            addr,
            stop,
            requests,
            task: Some(task),
            _certs: certs,
        }
    }
}

impl Drop for NoResponseServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(task) = self.task.take() {
            let joined = task.join();
            // Do not turn a failed assertion in the test body into an abort by
            // panicking again while the test is already unwinding.
            if !thread::panicking() {
                joined.expect("join test server");
            }
        }
    }
}

#[test]
fn timed_out_requests_cancel_streams_and_finish_all_retries() {
    const REQUESTS: usize = 2;
    let server = NoResponseServer::start(false);
    let mut child = Command::new(env!("CARGO_BIN_EXE_h3_client"))
        .args([
            "--connect",
            &server.addr.to_string(),
            "--requests",
            &REQUESTS.to_string(),
            "--parallel-streams",
            "2",
            "--request-timeout-ms",
            "50",
            "--max-request-retries",
            "2",
            "--quiet",
            "--insecure",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start HTTP/3 client");

    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().expect("poll client process").is_none() {
        if Instant::now() >= deadline {
            child.kill().expect("stop stalled client");
            let output = child
                .wait_with_output()
                .expect("collect stalled client output");
            panic!(
                "client stalled; peer saw {} request attempts; output: {} stderr: {}",
                server.requests.load(Ordering::Relaxed),
                String::from_utf8_lossy(&output.stdout).lines().count(),
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().expect("collect client output");
    assert!(!output.status.success());
    let failure = String::from_utf8_lossy(&output.stderr);
    assert!(
        failure.contains(&format!("{REQUESTS} of {REQUESTS} request(s) failed")),
        "{failure}"
    );
    assert!(
        server.requests.load(Ordering::Relaxed) >= REQUESTS * 2,
        "expected retries, peer saw only {} request attempts; client: {failure}",
        server.requests.load(Ordering::Relaxed),
    );
}

#[test]
fn completed_response_still_succeeds_before_request_timeout() {
    let server = NoResponseServer::start(true);
    let mut child = Command::new(env!("CARGO_BIN_EXE_h3_client"))
        .args([
            "--connect",
            &server.addr.to_string(),
            "--requests",
            "1",
            "--parallel-streams",
            "1",
            "--request-timeout-ms",
            "1000",
            "--report-latency",
            "--quiet",
            "--insecure",
        ])
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("start HTTP/3 client");

    let deadline = Instant::now() + Duration::from_secs(3);
    while child.try_wait().expect("poll client process").is_none() {
        if Instant::now() >= deadline {
            child.kill().expect("stop stalled client");
            let output = child
                .wait_with_output()
                .expect("collect stalled client output");
            panic!(
                "normal response stalled: {}",
                String::from_utf8_lossy(&output.stderr)
            );
        }
        thread::sleep(Duration::from_millis(10));
    }
    let output = child.wait_with_output().expect("collect client output");
    assert!(
        output.status.success(),
        "{}",
        String::from_utf8_lossy(&output.stderr)
    );
    assert!(String::from_utf8_lossy(&output.stdout).starts_with("1 "));
}
