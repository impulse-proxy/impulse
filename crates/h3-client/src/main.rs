use std::{
    collections::{HashMap, VecDeque},
    net::{IpAddr, Ipv4Addr, SocketAddr, UdpSocket},
    time::{Duration, Instant},
};

use clap::Parser;
use quiche::h3::NameValue;
use rand::RngCore;

const MAX_DATAGRAM_SIZE_BYTES: usize = 65_535;
const MAX_UDP_PAYLOAD_BYTES: usize = 1_350;
const UDP_READ_TIMEOUT_MS: u64 = 50;
const REQUEST_TIMEOUT_SECS: u64 = 5;
const QUIC_IDLE_TIMEOUT_MS: u64 = 5_000;
const QUIC_INITIAL_MAX_DATA: u64 = 10_000_000;
const QUIC_INITIAL_STREAM_DATA: u64 = 1_000_000;
const QUIC_INITIAL_MAX_STREAMS_BIDI: u64 = 100;
const QUIC_INITIAL_MAX_STREAMS_UNI: u64 = 100;
const IDLE_CONNECTIONS_PER_LOOPBACK_IP: usize = 10_000;
const H3_REQUEST_CANCELLED: u64 = 0x10c;

#[derive(Parser)]
#[command(version, about = "Minimal HTTP/3 client using quiche")]
struct Cli {
    #[arg(long, default_value = "127.0.0.1:9889")]
    connect: String,

    #[arg(long, default_value = "/")]
    path: String,

    #[arg(long, default_value = "GET")]
    method: String,

    #[arg(long, default_value = "localhost")]
    host: String,

    /// Additional request headers as `name=value`. Repeat to add more headers.
    /// Pseudo-headers such as `:protocol=websocket` are supported.
    #[arg(long = "header")]
    headers: Vec<String>,

    #[arg(long)]
    insecure: bool,

    /// Number of requests to execute in this process.
    #[arg(long, default_value_t = 1)]
    requests: usize,

    /// Keep an established HTTP/3 connection idle for this many milliseconds.
    /// Use with `--requests 0` to create an idle connection for load tests.
    #[arg(long)]
    idle_for_ms: Option<u64>,

    /// Number of idle connections to hold in this process. Requires --requests 0.
    #[arg(long, default_value_t = 1)]
    idle_connections: usize,

    /// Maximum number of in-flight HTTP/3 request streams on a single QUIC connection.
    #[arg(long, default_value_t = 1)]
    parallel_streams: usize,

    /// Emit one line per request as: "<ok:0|1> <latency_ns>".
    /// Intended for load scripts that aggregate per-request latency.
    #[arg(long)]
    report_latency: bool,

    /// Suppress response headers/body output.
    #[arg(long)]
    quiet: bool,

    /// Per-attempt timeout in milliseconds for in-flight requests.
    #[arg(long, default_value_t = REQUEST_TIMEOUT_SECS * 1000)]
    request_timeout_ms: u64,

    /// Additional retries for transport-level request failures.
    #[arg(long, default_value_t = 0)]
    max_request_retries: usize,

    /// Additional connection re-establishment attempts.
    #[arg(long, default_value_t = 0)]
    max_connection_retries: usize,
}

struct InflightRequest {
    request_id: usize,
    first_start: Instant,
    attempt_start: Instant,
    body: Vec<u8>,
}

struct IdleConnection {
    socket: mio::net::UdpSocket,
    local_addr: SocketAddr,
    conn: quiche::Connection,
    _h3: Option<quiche::h3::Connection>,
}

fn emit_request_result(ok: bool, latency_ns: u128, report_latency: bool) {
    if report_latency {
        println!("{} {}", if ok { 1 } else { 0 }, latency_ns);
    }
}

fn should_retry_request(attempts_started: usize, max_request_retries: usize) -> bool {
    attempts_started <= max_request_retries
}

fn effective_read_timeout(
    timeout: Option<Duration>,
    request_timeout: Option<Duration>,
) -> Duration {
    timeout
        .unwrap_or(Duration::from_millis(UDP_READ_TIMEOUT_MS))
        .min(request_timeout.unwrap_or(Duration::MAX))
        .max(Duration::from_millis(1))
}

fn quic_timeout_due(timeout: Option<Duration>) -> bool {
    timeout.is_some_and(|timeout| timeout.is_zero())
}

fn parse_header_arg(header: &str) -> Result<(Vec<u8>, Vec<u8>), String> {
    let (name, value) = header
        .split_once('=')
        .ok_or_else(|| format!("invalid --header '{header}': expected name=value"))?;
    let name = name.trim();
    let value = value.trim();
    if name.is_empty() {
        return Err(format!("invalid --header '{header}': header name is empty"));
    }
    Ok((name.as_bytes().to_vec(), value.as_bytes().to_vec()))
}

fn open_connection(
    config: &mut quiche::Config,
    host: &str,
    local_addr: SocketAddr,
    peer_addr: SocketAddr,
) -> Result<quiche::Connection, Box<dyn std::error::Error>> {
    let mut scid_bytes = [0u8; quiche::MAX_CONN_ID_LEN];
    rand::thread_rng().fill_bytes(&mut scid_bytes);
    let scid = quiche::ConnectionId::from_ref(&scid_bytes);
    Ok(quiche::connect(
        Some(host),
        &scid,
        local_addr,
        peer_addr,
        config,
    )?)
}

fn client_config(cli: &Cli) -> Result<quiche::Config, quiche::Error> {
    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
    config.set_max_idle_timeout(
        cli.idle_for_ms
            .map(|duration| duration.saturating_add(600_000))
            .unwrap_or(QUIC_IDLE_TIMEOUT_MS),
    );
    config.set_max_recv_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_max_send_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_initial_max_data(QUIC_INITIAL_MAX_DATA);
    config.set_initial_max_stream_data_bidi_local(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_bidi_remote(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_uni(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_streams_bidi(QUIC_INITIAL_MAX_STREAMS_BIDI);
    config.set_initial_max_streams_uni(QUIC_INITIAL_MAX_STREAMS_UNI);
    config.enable_early_data();
    config.verify_peer(!cli.insecure);
    Ok(config)
}

fn flush_idle_egress(
    conn: &mut quiche::Connection,
    socket: &mio::net::UdpSocket,
    out: &mut [u8],
) -> Result<(), Box<dyn std::error::Error>> {
    loop {
        match conn.send(out) {
            Ok((written, send_info)) => match socket.send_to(&out[..written], send_info.to) {
                Ok(_) => {}
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => return Ok(()),
                Err(error) => return Err(error.into()),
            },
            Err(quiche::Error::Done) => return Ok(()),
            Err(error) => return Err(error.into()),
        }
    }
}

fn idle_local_addr(index: usize, peer_addr: SocketAddr) -> Result<SocketAddr, &'static str> {
    let ip = match peer_addr.ip() {
        IpAddr::V4(peer_ip) if peer_ip.is_loopback() => {
            let source_index = u32::try_from(index / IDLE_CONNECTIONS_PER_LOOPBACK_IP)
                .map_err(|_| "too many idle connections for loopback source addresses")?;
            let source_ip = u32::from(Ipv4Addr::LOCALHOST)
                .checked_add(source_index)
                .filter(|address| *address <= u32::from(Ipv4Addr::new(127, 255, 255, 254)))
                .ok_or("too many idle connections for loopback source addresses")?;
            IpAddr::V4(Ipv4Addr::from(source_ip))
        }
        IpAddr::V4(_) => IpAddr::V4(Ipv4Addr::UNSPECIFIED),
        IpAddr::V6(_) => IpAddr::V6(std::net::Ipv6Addr::UNSPECIFIED),
    };
    Ok(SocketAddr::new(ip, 0))
}

fn run_idle_connections(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let peer_addr: SocketAddr = cli.connect.parse()?;
    let idle_for = Duration::from_millis(cli.idle_for_ms.ok_or("idle mode requires a duration")?);
    let mut config = client_config(cli)?;
    let mut poll = mio::Poll::new()?;
    let mut events = mio::Events::with_capacity(1024);
    let mut connections = Vec::with_capacity(cli.idle_connections);
    let mut out = [0u8; MAX_DATAGRAM_SIZE_BYTES];

    for index in 0..cli.idle_connections {
        let standard_socket = UdpSocket::bind(idle_local_addr(index, peer_addr)?)?;
        standard_socket.set_nonblocking(true)?;
        let local_addr = standard_socket.local_addr()?;
        let mut socket = mio::net::UdpSocket::from_std(standard_socket);
        poll.registry()
            .register(&mut socket, mio::Token(index), mio::Interest::READABLE)?;
        let mut conn = open_connection(&mut config, &cli.host, local_addr, peer_addr)?;
        flush_idle_egress(&mut conn, &socket, &mut out)?;
        connections.push(IdleConnection {
            socket,
            local_addr,
            conn,
            _h3: None,
        });
        if index % 64 == 63 {
            std::thread::sleep(Duration::from_millis(100));
        }
    }

    let mut ready = 0usize;
    let mut buf = [0u8; MAX_DATAGRAM_SIZE_BYTES];
    let mut next_timeout_check = Instant::now();
    let mut idle_deadline = None;
    while ready < cli.idle_connections
        || idle_deadline.is_some_and(|deadline| Instant::now() < deadline)
    {
        let timeout = idle_deadline
            .map(|deadline| {
                deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(50))
            })
            .unwrap_or(Duration::from_millis(50));
        poll.poll(&mut events, Some(timeout))?;

        for event in &events {
            let Some(state) = connections.get_mut(event.token().0) else {
                continue;
            };
            loop {
                match state.socket.recv_from(&mut buf) {
                    Ok((len, from)) => {
                        let recv_info = quiche::RecvInfo {
                            from,
                            to: state.local_addr,
                        };
                        if let Err(error) = state.conn.recv(&mut buf[..len], recv_info)
                            && error != quiche::Error::Done
                        {
                            return Err(format!("idle connection receive failed: {error}").into());
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => break,
                    Err(error) => return Err(error.into()),
                }
            }
            flush_idle_egress(&mut state.conn, &state.socket, &mut out)?;
            if state._h3.is_none() && (state.conn.is_established() || state.conn.is_in_early_data())
            {
                state._h3 = Some(quiche::h3::Connection::with_transport(
                    &mut state.conn,
                    &quiche::h3::Config::new()?,
                )?);
                ready += 1;
                eprintln!("idle-ready");
            }
        }

        if Instant::now() >= next_timeout_check {
            for state in &mut connections {
                if quic_timeout_due(state.conn.timeout()) {
                    state.conn.on_timeout();
                    flush_idle_egress(&mut state.conn, &state.socket, &mut out)?;
                }
            }
            next_timeout_check = Instant::now() + Duration::from_millis(50);
        }

        if ready == cli.idle_connections && idle_deadline.is_none() {
            idle_deadline = Some(Instant::now() + idle_for);
        }

        if connections.iter().any(|state| state.conn.is_closed()) {
            return Err("an HTTP/3 connection closed during the idle interval".into());
        }
    }

    if ready != cli.idle_connections {
        return Err(format!(
            "only {ready} of {} idle HTTP/3 connections became ready",
            cli.idle_connections
        )
        .into());
    }
    Ok(())
}

fn flush_egress(
    conn: &mut quiche::Connection,
    socket: &UdpSocket,
    out: &mut [u8],
) -> Result<(), quiche::Error> {
    loop {
        match conn.send(out) {
            Ok((write, send_info)) => {
                let _ = socket.send_to(&out[..write], send_info.to);
            }
            Err(quiche::Error::Done) => return Ok(()),
            Err(e) => return Err(e),
        }
    }
}

#[allow(clippy::too_many_arguments)]
fn retry_or_fail_request(
    request_id: usize,
    request_attempts: &[usize],
    request_started: &[Option<Instant>],
    pending: &mut VecDeque<usize>,
    max_request_retries: usize,
    failures: &mut usize,
    completed: &mut usize,
    report_latency: bool,
) {
    if should_retry_request(request_attempts[request_id], max_request_retries) {
        pending.push_back(request_id);
        return;
    }

    *failures = failures.saturating_add(1);
    *completed = completed.saturating_add(1);
    let latency_ns = request_started[request_id]
        .map(|start| start.elapsed().as_nanos())
        .unwrap_or(0);
    emit_request_result(false, latency_ns, report_latency);
}

fn cancel_stream(conn: &mut quiche::Connection, stream_id: u64) -> Result<(), quiche::Error> {
    let mut unexpected_error = None;
    for direction in [quiche::Shutdown::Read, quiche::Shutdown::Write] {
        let result = conn.stream_shutdown(stream_id, direction, H3_REQUEST_CANCELLED);
        match result {
            Ok(()) | Err(quiche::Error::Done | quiche::Error::InvalidStreamState(_)) => {}
            Err(error) => {
                unexpected_error.get_or_insert(error);
            }
        }
    }

    unexpected_error.map_or(Ok(()), Err)
}

fn run_client(cli: &Cli) -> Result<(), Box<dyn std::error::Error>> {
    let peer_addr: SocketAddr = cli.connect.parse()?;
    let bind_addr: SocketAddr = "0.0.0.0:0".parse()?;

    let socket = UdpSocket::bind(bind_addr)?;
    let local_addr = socket.local_addr()?;

    let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION)?;
    config.set_application_protos(quiche::h3::APPLICATION_PROTOCOL)?;
    config.set_max_idle_timeout(
        cli.idle_for_ms
            .map(|duration| duration.saturating_add(QUIC_IDLE_TIMEOUT_MS))
            .unwrap_or(QUIC_IDLE_TIMEOUT_MS),
    );
    config.set_max_recv_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_max_send_udp_payload_size(MAX_UDP_PAYLOAD_BYTES);
    config.set_initial_max_data(QUIC_INITIAL_MAX_DATA);
    config.set_initial_max_stream_data_bidi_local(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_bidi_remote(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_stream_data_uni(QUIC_INITIAL_STREAM_DATA);
    config.set_initial_max_streams_bidi(QUIC_INITIAL_MAX_STREAMS_BIDI);
    config.set_initial_max_streams_uni(QUIC_INITIAL_MAX_STREAMS_UNI);
    config.enable_early_data();
    config.verify_peer(!cli.insecure);

    let mut conn = open_connection(&mut config, &cli.host, local_addr, peer_addr)?;
    let mut h3_conn: Option<quiche::h3::Connection> = None;

    let mut out = [0u8; MAX_DATAGRAM_SIZE_BYTES];
    let mut buf = [0u8; MAX_DATAGRAM_SIZE_BYTES];

    let mut reconnect_attempts = 0usize;
    let mut pending: VecDeque<usize> = (0..cli.requests).collect();
    let mut request_attempts = vec![0usize; cli.requests];
    let mut request_started: Vec<Option<Instant>> = vec![None; cli.requests];
    let mut completed = 0usize;
    let mut failures = 0usize;
    let mut last_error: Option<String> = None;
    let mut inflight: HashMap<u64, InflightRequest> = HashMap::new();
    let per_request_timeout = Duration::from_millis(cli.request_timeout_ms);
    let extra_headers = cli
        .headers
        .iter()
        .map(|header| parse_header_arg(header))
        .collect::<Result<Vec<_>, _>>()?;

    // Kick off handshake packet(s).
    let _ = flush_egress(&mut conn, &socket, &mut out);

    let mut idle_deadline = None;
    let mut idle_ready_reported = false;
    while completed < cli.requests
        || cli
            .idle_for_ms
            .is_some_and(|_| idle_deadline.is_none_or(|deadline| Instant::now() < deadline))
    {
        let mut reconnect_requested = false;

        if let Some(h3) = h3_conn.as_mut() {
            // Submit pending requests before waiting for another datagram.
            while inflight.len() < cli.parallel_streams {
                let Some(request_id) = pending.pop_front() else {
                    break;
                };
                let first_start = *request_started[request_id].get_or_insert_with(Instant::now);

                let mut req = vec![
                    quiche::h3::Header::new(b":method", cli.method.as_bytes()),
                    quiche::h3::Header::new(b":scheme", b"https"),
                    quiche::h3::Header::new(b":authority", cli.host.as_bytes()),
                    quiche::h3::Header::new(b":path", cli.path.as_bytes()),
                    quiche::h3::Header::new(b"user-agent", b"impulse-h3-client"),
                ];
                req.extend(
                    extra_headers
                        .iter()
                        .map(|(name, value)| quiche::h3::Header::new(name, value)),
                );

                match h3.send_request(&mut conn, &req, true) {
                    Ok(stream_id) => {
                        request_attempts[request_id] =
                            request_attempts[request_id].saturating_add(1);
                        inflight.insert(
                            stream_id,
                            InflightRequest {
                                request_id,
                                first_start,
                                attempt_start: Instant::now(),
                                body: Vec::new(),
                            },
                        );
                    }
                    Err(quiche::h3::Error::Done)
                    | Err(quiche::h3::Error::StreamBlocked)
                    | Err(quiche::h3::Error::TransportError(quiche::Error::StreamLimit)) => {
                        pending.push_front(request_id);
                        break;
                    }
                    Err(e) => {
                        request_attempts[request_id] =
                            request_attempts[request_id].saturating_add(1);
                        last_error = Some(format!("send_request failed: {e:?}"));
                        retry_or_fail_request(
                            request_id,
                            &request_attempts,
                            &request_started,
                            &mut pending,
                            cli.max_request_retries,
                            &mut failures,
                            &mut completed,
                            cli.report_latency,
                        );
                    }
                }
            }
        }

        // Flush pending egress packets.
        if let Err(e) = flush_egress(&mut conn, &socket, &mut out) {
            last_error = Some(format!("send failed: {e:?}"));
            reconnect_requested = true;
        }

        let request_timeout = inflight
            .values()
            .map(|state| per_request_timeout.saturating_sub(state.attempt_start.elapsed()))
            .min();
        let timeout = effective_read_timeout(conn.timeout(), request_timeout);
        socket.set_read_timeout(Some(timeout))?;

        match socket.recv_from(&mut buf) {
            Ok((len, from)) => {
                let recv_info = quiche::RecvInfo {
                    from,
                    to: local_addr,
                };
                if let Err(e) = conn.recv(&mut buf[..len], recv_info) {
                    last_error = Some(format!("recv failed: {e:?}"));
                }
            }
            Err(ref e)
                if e.kind() == std::io::ErrorKind::WouldBlock
                    || e.kind() == std::io::ErrorKind::TimedOut =>
            {
                conn.on_timeout();
            }
            Err(e) => {
                last_error = Some(e.to_string());
            }
        }

        if h3_conn.is_none() && (conn.is_established() || conn.is_in_early_data()) {
            let h3_config = quiche::h3::Config::new()?;
            h3_conn = Some(quiche::h3::Connection::with_transport(
                &mut conn, &h3_config,
            )?);
            if let Some(idle_for_ms) = cli.idle_for_ms {
                idle_deadline = Some(Instant::now() + Duration::from_millis(idle_for_ms));
                if !idle_ready_reported {
                    eprintln!("idle-ready");
                    idle_ready_reported = true;
                }
            }
        }

        if let Some(h3) = h3_conn.as_mut() {
            loop {
                match h3.poll(&mut conn) {
                    Ok((_stream_id, quiche::h3::Event::Headers { list, .. })) => {
                        if !cli.quiet && !cli.report_latency && cli.requests == 1 {
                            for header in list {
                                let name = String::from_utf8_lossy(header.name());
                                let value = String::from_utf8_lossy(header.value());
                                println!("{name}: {value}");
                            }
                            println!();
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Data)) => loop {
                        match h3.recv_body(&mut conn, stream_id, &mut buf) {
                            Ok(read) => {
                                if let Some(state) = inflight.get_mut(&stream_id) {
                                    state.body.extend_from_slice(&buf[..read]);
                                }
                            }
                            Err(quiche::h3::Error::Done) => break,
                            Err(e) => {
                                if let Some(state) = inflight.remove(&stream_id) {
                                    last_error = Some(format!("recv_body failed: {e:?}"));
                                    if let Err(cancel_error) = cancel_stream(&mut conn, stream_id) {
                                        last_error = Some(format!(
                                            "recv_body failed: {e:?}; stream cancellation failed: {cancel_error:?}"
                                        ));
                                    }
                                    if let Err(error) = flush_egress(&mut conn, &socket, &mut out) {
                                        last_error = Some(format!(
                                            "recv_body failed: {e:?}; stream cancellation send failed: {error:?}"
                                        ));
                                        reconnect_requested = true;
                                    }
                                    retry_or_fail_request(
                                        state.request_id,
                                        &request_attempts,
                                        &request_started,
                                        &mut pending,
                                        cli.max_request_retries,
                                        &mut failures,
                                        &mut completed,
                                        cli.report_latency,
                                    );
                                }
                                break;
                            }
                        }
                    },
                    Ok((stream_id, quiche::h3::Event::Finished)) => {
                        if let Some(state) = inflight.remove(&stream_id) {
                            let latency_ns = state.first_start.elapsed().as_nanos();
                            completed = completed.saturating_add(1);
                            emit_request_result(true, latency_ns, cli.report_latency);

                            if !cli.quiet
                                && !cli.report_latency
                                && cli.requests == 1
                                && !state.body.is_empty()
                            {
                                let body = String::from_utf8_lossy(&state.body);
                                println!("{body}");
                            }
                        }
                    }
                    Ok((stream_id, quiche::h3::Event::Reset(_))) => {
                        if let Some(state) = inflight.remove(&stream_id) {
                            retry_or_fail_request(
                                state.request_id,
                                &request_attempts,
                                &request_started,
                                &mut pending,
                                cli.max_request_retries,
                                &mut failures,
                                &mut completed,
                                cli.report_latency,
                            );
                        }
                    }
                    Ok((_stream_id, quiche::h3::Event::PriorityUpdate)) => {}
                    Ok((_stream_id, quiche::h3::Event::GoAway)) => {}
                    Err(quiche::h3::Error::Done) => break,
                    Err(e) => {
                        last_error = Some(format!("h3 poll failed: {e:?}"));
                        reconnect_requested = true;
                        break;
                    }
                }
            }
        }

        // Per-request timeout enforcement for in-flight streams.
        let mut timed_out = Vec::new();
        for (stream_id, state) in &inflight {
            if state.attempt_start.elapsed() > per_request_timeout {
                timed_out.push(*stream_id);
            }
        }
        for stream_id in timed_out {
            if let Some(state) = inflight.remove(&stream_id) {
                if let Err(error) = cancel_stream(&mut conn, stream_id) {
                    last_error = Some(format!("stream cancellation failed: {error:?}"));
                }
                if let Err(error) = flush_egress(&mut conn, &socket, &mut out) {
                    last_error = Some(format!("stream cancellation send failed: {error:?}"));
                    reconnect_requested = true;
                }
                retry_or_fail_request(
                    state.request_id,
                    &request_attempts,
                    &request_started,
                    &mut pending,
                    cli.max_request_retries,
                    &mut failures,
                    &mut completed,
                    cli.report_latency,
                );
            }
        }

        if conn.is_closed() {
            if cli.requests == 0 {
                return Err("connection closed before idle interval completed".into());
            }
            reconnect_requested = true;
        }

        if reconnect_requested && completed < cli.requests {
            for (_stream_id, state) in inflight.drain() {
                retry_or_fail_request(
                    state.request_id,
                    &request_attempts,
                    &request_started,
                    &mut pending,
                    cli.max_request_retries,
                    &mut failures,
                    &mut completed,
                    cli.report_latency,
                );
            }

            if completed >= cli.requests {
                break;
            }

            if reconnect_attempts >= cli.max_connection_retries {
                while let Some(request_id) = pending.pop_front() {
                    failures = failures.saturating_add(1);
                    completed = completed.saturating_add(1);
                    let latency_ns = request_started[request_id]
                        .map(|start| start.elapsed().as_nanos())
                        .unwrap_or(0);
                    emit_request_result(false, latency_ns, cli.report_latency);
                }
                break;
            }

            reconnect_attempts = reconnect_attempts.saturating_add(1);
            conn = open_connection(&mut config, &cli.host, local_addr, peer_addr)?;
            h3_conn = None;
            let _ = flush_egress(&mut conn, &socket, &mut out);
        }
    }

    if !cli.report_latency && failures > 0 {
        let suffix = last_error
            .as_deref()
            .map(|msg| format!(": {msg}"))
            .unwrap_or_default();
        return Err(format!(
            "{} of {} request(s) failed{}",
            failures, cli.requests, suffix
        )
        .into());
    }

    Ok(())
}

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let cli = Cli::parse();

    if cli.requests == 0 && cli.idle_for_ms.is_none() {
        return Err("--requests must be >= 1".into());
    }

    if cli.idle_for_ms == Some(0) {
        return Err("--idle-for-ms must be >= 1".into());
    }

    if cli.parallel_streams == 0 {
        return Err("--parallel-streams must be >= 1".into());
    }

    if cli.request_timeout_ms == 0 {
        return Err("--request-timeout-ms must be >= 1".into());
    }

    if cli.method.trim().is_empty() {
        return Err("--method must not be empty".into());
    }

    if cli.idle_connections == 0 {
        return Err("--idle-connections must be >= 1".into());
    }

    if cli.idle_connections > 1 {
        if cli.requests != 0 || cli.idle_for_ms.is_none() {
            return Err("--idle-connections > 1 requires --requests 0 and --idle-for-ms".into());
        }
        return run_idle_connections(&cli);
    }

    run_client(&cli)
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

    use super::{
        IDLE_CONNECTIONS_PER_LOOPBACK_IP, cancel_stream, effective_read_timeout, idle_local_addr,
        quic_timeout_due, should_retry_request,
    };

    #[test]
    fn retry_budget_interpretation_is_stable() {
        assert!(!should_retry_request(1, 0));
        assert!(should_retry_request(1, 1));
        assert!(!should_retry_request(2, 1));
        assert!(should_retry_request(3, 3));
    }

    #[test]
    fn cancel_stream_tolerates_a_stream_that_is_already_closed() {
        let mut config = quiche::Config::new(quiche::PROTOCOL_VERSION).expect("QUIC config");
        config
            .set_application_protos(quiche::h3::APPLICATION_PROTOCOL)
            .expect("HTTP/3 ALPN");
        let scid = [0u8; quiche::MAX_CONN_ID_LEN];
        let local = "127.0.0.1:10000".parse().expect("local address");
        let peer = "127.0.0.1:10001".parse().expect("peer address");
        let mut conn = quiche::connect(
            Some("localhost"),
            &quiche::ConnectionId::from_ref(&scid),
            local,
            peer,
            &mut config,
        )
        .expect("create QUIC connection");

        cancel_stream(&mut conn, 0).expect("closed streams are already cancelled");
    }

    #[test]
    fn socket_read_timeout_is_at_least_one_millisecond() {
        assert_eq!(
            effective_read_timeout(Some(Duration::ZERO), None),
            Duration::from_millis(1)
        );
        assert_eq!(
            effective_read_timeout(Some(Duration::from_millis(2)), None),
            Duration::from_millis(2)
        );
        assert_eq!(
            effective_read_timeout(None, None),
            Duration::from_millis(super::UDP_READ_TIMEOUT_MS)
        );
        assert_eq!(
            effective_read_timeout(
                Some(Duration::from_secs(5)),
                Some(Duration::from_millis(25))
            ),
            Duration::from_millis(25)
        );
    }

    #[test]
    fn quic_timeout_is_due_only_after_its_timer_expires() {
        assert!(quic_timeout_due(Some(Duration::ZERO)));
        assert!(!quic_timeout_due(Some(Duration::from_millis(1))));
        assert!(!quic_timeout_due(None));
    }

    #[test]
    fn idle_loopback_connections_rotate_source_ip_before_ephemeral_ports_exhaust() {
        let peer = "127.0.0.1:443".parse().expect("loopback peer");
        assert_eq!(
            idle_local_addr(0, peer).expect("first local address"),
            "127.0.0.1:0".parse().expect("first source IP")
        );
        assert_eq!(
            idle_local_addr(IDLE_CONNECTIONS_PER_LOOPBACK_IP, peer).expect("second local address"),
            "127.0.0.2:0".parse().expect("second source IP")
        );
    }
}
