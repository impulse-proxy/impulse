use std::{
    collections::HashMap,
    io::Write,
    net::{SocketAddr, TcpListener, TcpStream},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};

use http_body_util::BodyExt;
use impulse_config::{
    config::{
        ApiKeyAuth, Config, ResponseCache, ResponseCompression, RouteAuth, ScopedRateLimit,
        ScopedRateLimitScope, UpstreamTls,
    },
    runtime::{
        ListenerRuntimeConfig, RuntimeConfig, RuntimeDataPlaneTopology,
        RuntimeListenerWorkerAllocation,
    },
    validator::validate,
};
use impulse_contracts::HealthFailureReason;
use impulse_errors::classify_upstream_proxy_error;
use impulse_lb::{
    BackendHealthInput, BackendInput, BackendWeight, health::HealthTransition,
    upstream_pool::UpstreamPool,
};
use impulse_observability::Metrics;
use impulse_pingora_ingress::{ConnectionAdmission, PingoraDrainState};
use impulse_plugins::RouteExecutionClass;
use pingora_core::{
    Error, ErrorType, server::configuration::ServerConf, services::Service as PingoraService,
};
use pingora_proxy::ProxyHttp;

use super::{
    PingoraEdgeRequestService, PingoraListenerTask, PingoraRuntimeConnectionAdmission,
    PingoraWorkerSlots, pingora_ingress_services, record_passive_health_failure_unless_downstream,
    record_pingora_backend_failure_metrics, spawn_pingora_ingress_listener,
};
use crate::runtime::{
    bundle::RuntimeBundleHandle,
    connection::outcome::{ClassifiedBackendFailureInput, observe_classified_backend_failure},
    listener::Http3Service,
};

#[path = "../../tests/support/mod.rs"]
mod support;

use support::{
    net::local_listener_bind_available,
    parity::{
        ParityRequestSpec, ParityResponseSnapshot, ProtocolParityHarness, make_backend,
        make_upstream,
    },
    request_path::{
        HttpRequestSpec, reserve_unused_listener_port, run_http1_request_to, run_http2_request_to,
    },
};

struct PingoraTestService {
    shutdown: tokio::sync::watch::Sender<bool>,
    task: tokio::task::JoinHandle<()>,
    runtime_bundle: RuntimeBundleHandle,
    _runtime: tokio::runtime::Runtime,
}

impl PingoraTestService {
    fn start(config: impulse_config::config::Config) -> Result<(Self, SocketAddr), String> {
        validate(&config).map_err(|error| format!("config validation failed: {error}"))?;
        let runtime_config = RuntimeConfig::from_config(&config)
            .map_err(|error| format!("runtime config: {error}"))?;
        let bundle = Http3Service::build_runtime_bundle(
            "pingora-parity-test".to_string(),
            config.log.clone(),
            &runtime_config,
        )
        .map_err(|error| format!("runtime bundle: {error}"))?;
        let runtime_bundle = RuntimeBundleHandle::new(bundle);
        let mut services =
            pingora_ingress_services(&Arc::new(ServerConf::default()), runtime_bundle.clone())
                .map_err(|error| format!("Pingora ingress service: {error}"))?;
        let mut service = services
            .pop()
            .ok_or_else(|| "Pingora ingress did not create a service".to_string())?;
        let addr = SocketAddr::from(([127, 0, 0, 1], config.listen.port));
        let (shutdown, shutdown_watch) = tokio::sync::watch::channel(false);
        let runtime = tokio::runtime::Runtime::new().map_err(|error| error.to_string())?;
        let task = runtime.spawn(async move {
            #[cfg(unix)]
            service.start_service(None, shutdown_watch, 1).await;
            #[cfg(not(unix))]
            service.start_service(shutdown_watch, 1).await;
        });

        for _ in 0..50 {
            if TcpStream::connect_timeout(&addr, Duration::from_millis(20)).is_ok() {
                return Ok((
                    Self {
                        shutdown,
                        task,
                        runtime_bundle,
                        _runtime: runtime,
                    },
                    addr,
                ));
            }
            std::thread::sleep(Duration::from_millis(10));
        }

        task.abort();
        Err(format!("Pingora ingress did not listen on {addr}"))
    }

    fn metrics_text(&self) -> String {
        self.runtime_bundle
            .current()
            .shared_state
            .shared_services()
            .metrics
            .render_prometheus()
    }

    fn adaptive_admission(&self) -> Arc<impulse_policy::AdaptiveAdmission> {
        Arc::clone(
            &self
                .runtime_bundle
                .current()
                .shared_state
                .generation_state()
                .resilience
                .adaptive_admission,
        )
    }
}

impl Drop for PingoraTestService {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

fn prometheus_counter_value(metrics: &str, series: &str) -> u64 {
    metrics
        .lines()
        .find_map(|line| {
            let (name, value) = line.rsplit_once(' ')?;
            (name == series).then(|| value.parse().ok()).flatten()
        })
        .unwrap_or_default()
}

fn prometheus_labeled_counter_sum(metrics: &str, family: &str) -> u64 {
    metrics
        .lines()
        .filter_map(|line| {
            let (series, value) = line.rsplit_once(' ')?;
            series
                .starts_with(&format!("{family}{{"))
                .then(|| value.parse::<u64>().ok())
                .flatten()
        })
        .sum()
}

#[test]
fn downstream_pingora_errors_do_not_count_toward_passive_backend_health() {
    let pool = Arc::new(std::sync::RwLock::new(UpstreamPool::new([
        BackendInput::new(
            "backend-a",
            "http://127.0.0.1:8080",
            0,
            BackendWeight::new(1),
            Some(BackendHealthInput::new(3, 1, Duration::ZERO, false)),
        ),
    ])));
    let metrics = crate::Metrics::new(1, [String::from("api")]);

    for _ in 0..3 {
        let mut error = Error::new_down(ErrorType::H2Error);
        error.set_retry(true);
        assert_eq!(
            record_pingora_error_for_health(&error, &pool, &metrics),
            None
        );
    }
    assert!(pool.read().expect("health pool").is_backend_healthy(0));

    for attempt in 0..3 {
        let error = Error::new_up(ErrorType::ConnectTimedout);
        let transition = record_pingora_error_for_health(&error, &pool, &metrics);
        if attempt < 2 {
            assert_eq!(transition, None);
            assert!(pool.read().expect("health pool").is_backend_healthy(0));
        } else {
            assert_eq!(transition, Some(HealthTransition::EnteredCooldown));
            assert!(!pool.read().expect("health pool").is_backend_healthy(0));
        }
    }
}

#[test]
fn local_fd_exhaustion_is_detected_from_the_root_cause() {
    use std::io;

    use super::error::is_local_fd_exhaustion;

    for code in [libc::EMFILE, libc::ENFILE] {
        let error = Error::because(
            ErrorType::SocketError,
            "failed to create socket",
            io::Error::from_raw_os_error(code),
        );
        assert!(is_local_fd_exhaustion(&error), "errno {code}");
    }

    let refused = Error::because(
        ErrorType::ConnectRefused,
        "connect",
        io::Error::from_raw_os_error(libc::ECONNREFUSED),
    );
    assert!(!is_local_fd_exhaustion(&refused));
    assert!(!is_local_fd_exhaustion(&Error::new_up(
        ErrorType::ConnectTimedout
    )));
}

#[test]
fn local_fd_exhaustion_does_not_count_toward_backend_health_even_after_timeout() {
    let error = Error::because(
        ErrorType::SocketError,
        "failed to create socket",
        std::io::Error::from_raw_os_error(libc::EMFILE),
    );
    for timeout_elapsed in [false, true] {
        let mut recorded = false;
        record_passive_health_failure_unless_downstream(&error, timeout_elapsed, || {
            recorded = true;
        });
        assert!(!recorded, "timeout_elapsed={timeout_elapsed}");
    }
}

#[test]
fn pingora_backend_timeout_updates_worker_and_route_failure_metrics() {
    let metrics = Metrics::new(1, vec!["api".to_string()]);
    metrics.bind_worker_slot(0);

    record_pingora_backend_failure_metrics(&metrics, "api", HealthFailureReason::Timeout);

    let rendered = metrics.render_prometheus();
    assert!(rendered.contains("impulse_backend_timeouts 1\n"));
    assert!(rendered.contains("impulse_route_backend_error_total{route=\"api\"} 1\n"));
    assert!(rendered.lines().any(|line| {
        line.starts_with("impulse_worker_backend_timeouts{") && line.ends_with(" 1")
    }));
}

#[test]
fn pingora_transport_failure_updates_worker_and_route_failure_metrics() {
    let metrics = Metrics::new(1, vec!["api".to_string()]);
    metrics.bind_worker_slot(0);

    record_pingora_backend_failure_metrics(&metrics, "api", HealthFailureReason::Transport);

    let rendered = metrics.render_prometheus();
    assert!(rendered.contains("impulse_backend_errors 1\n"));
    assert!(rendered.contains("impulse_route_backend_error_total{route=\"api\"} 1\n"));
    assert!(rendered.lines().any(|line| {
        line.starts_with("impulse_worker_backend_errors{") && line.ends_with(" 1")
    }));
}

#[test]
fn downstream_and_local_fd_errors_do_not_update_backend_failure_metrics() {
    let metrics = Metrics::new(1, vec!["api".to_string()]);
    metrics.bind_worker_slot(0);
    let downstream_error = Error::new_down(ErrorType::H2Error);
    record_passive_health_failure_unless_downstream(&downstream_error, false, || {
        record_pingora_backend_failure_metrics(&metrics, "api", HealthFailureReason::Transport);
    });

    let fd_error = Error::because(
        ErrorType::SocketError,
        "failed to create socket",
        std::io::Error::from_raw_os_error(libc::EMFILE),
    );
    for timeout_elapsed in [false, true] {
        record_passive_health_failure_unless_downstream(&fd_error, timeout_elapsed, || {
            record_pingora_backend_failure_metrics(&metrics, "api", HealthFailureReason::Transport);
        });
    }

    let rendered = metrics.render_prometheus();
    assert!(rendered.contains("impulse_backend_timeouts 0\n"));
    assert!(rendered.contains("impulse_backend_errors 0\n"));
    assert!(rendered.contains("impulse_route_backend_error_total{route=\"api\"} 0\n"));
    assert!(rendered.lines().any(|line| {
        line.starts_with("impulse_worker_backend_timeouts{") && line.ends_with(" 0")
    }));
    assert!(rendered.lines().any(|line| {
        line.starts_with("impulse_worker_backend_errors{") && line.ends_with(" 0")
    }));
}

#[test]
fn pingora_http1_and_http2_timeouts_update_backend_failure_metrics() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_backend(|_request| async {
        tokio::time::sleep(Duration::from_secs(1)).await;
        Ok::<_, std::convert::Infallible>(http::Response::new(http_body_util::Full::new(
            bytes::Bytes::from_static(b"slow\n"),
        )))
    });
    let mut config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/api",
            vec![make_backend("backend-a", backend_addr.to_string())],
            None,
            "round-robin",
        ),
    )]));
    config.listen.port = reserve_unused_listener_port();
    config.performance.backend_timeout_ms = 300;
    config.performance.backend_connect_timeout_ms = 300;
    let mut h3_config = config.clone();
    let (pingora, address) = PingoraTestService::start(config).expect("start Pingora ingress");
    h3_config.listen.port = reserve_unused_listener_port();
    harness
        .start_listener(h3_config)
        .expect("start HTTP/3 ingress");

    let baseline = pingora.metrics_text();
    assert_eq!(
        prometheus_counter_value(&baseline, "impulse_backend_timeouts"),
        0
    );
    assert_eq!(
        prometheus_counter_value(
            &baseline,
            "impulse_route_backend_error_total{route=\"api\"}"
        ),
        0
    );

    let response = run_http1_request_to(
        address,
        harness.cert_path(),
        HttpRequestSpec::get("localhost", "/api/slow"),
    )
    .expect("HTTP/1 timeout response");
    assert_eq!(response.status, 503);
    assert_eq!(response.body.as_slice(), b"upstream timeout\n");
    assert_eq!(response.header("content-type"), Some("text/plain"));
    assert_eq!(response.header("content-length"), Some("17"));

    let after_http1 = pingora.metrics_text();
    assert_eq!(
        prometheus_counter_value(&after_http1, "impulse_backend_timeouts"),
        1
    );
    assert_eq!(
        prometheus_labeled_counter_sum(&after_http1, "impulse_worker_backend_timeouts"),
        1
    );
    assert_eq!(
        prometheus_counter_value(
            &after_http1,
            "impulse_route_backend_error_total{route=\"api\"}"
        ),
        1
    );
    assert_eq!(
        prometheus_counter_value(&after_http1, "impulse_route_timeout_total{route=\"api\"}"),
        1
    );

    let response = run_http2_request_to(
        address,
        harness.cert_path(),
        HttpRequestSpec::get("localhost", "/api/slow"),
    )
    .expect("HTTP/2 timeout response");
    assert_eq!(response.status, 503);
    assert_eq!(response.body.as_slice(), b"upstream timeout\n");
    assert_eq!(response.header("content-type"), Some("text/plain"));
    assert_eq!(response.header("content-length"), Some("17"));

    let after_http2 = pingora.metrics_text();
    assert_eq!(
        prometheus_counter_value(&after_http2, "impulse_backend_timeouts"),
        2
    );
    assert_eq!(
        prometheus_labeled_counter_sum(&after_http2, "impulse_worker_backend_timeouts"),
        2
    );
    assert_eq!(
        prometheus_counter_value(
            &after_http2,
            "impulse_route_backend_error_total{route=\"api\"}"
        ),
        2
    );
    assert_eq!(
        prometheus_counter_value(&after_http2, "impulse_route_timeout_total{route=\"api\"}"),
        2
    );

    let h3 = harness
        .run_quic(ParityRequestSpec {
            selected_response_headers: &["content-type", "content-length"],
            ..ParityRequestSpec::get("localhost", "/api/slow")
        })
        .expect("HTTP/3 timeout response");
    assert_eq!(h3.response.status, 503);
    assert_eq!(h3.response.body.as_slice(), b"upstream timeout\n");
    assert_eq!(
        h3.response
            .selected_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-type"))
            .map(|(_, value)| value.as_str()),
        Some("text/plain")
    );
    assert_eq!(
        h3.response
            .selected_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("content-length"))
            .map(|(_, value)| value.as_str()),
        Some("17")
    );
}

#[test]
fn pingora_and_http3_share_connection_failure_response() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let unused_listener = TcpListener::bind("127.0.0.1:0").expect("bind unused backend port");
    let unused_addr = unused_listener.local_addr().expect("unused backend addr");
    drop(unused_listener);
    let config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/connect-fail",
            vec![make_backend(
                "refused-backend",
                format!("http://{unused_addr}"),
            )],
            None,
            "round-robin",
        ),
    )]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let request = HttpRequestSpec::get("localhost", "/connect-fail");
    let h1 = run_http1_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/1 connection failure response");
    let h2 = run_http2_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/2 connection failure response");
    let h3 = harness
        .run_quic(ParityRequestSpec::get("localhost", "/connect-fail"))
        .expect("HTTP/3 connection failure response");

    for (protocol, response) in [("HTTP/1", &h1), ("HTTP/2", &h2)] {
        assert_eq!(response.status, 502, "{protocol} status");
        assert_eq!(
            response.body.as_slice(),
            b"upstream error\n",
            "{protocol} body"
        );
    }
    assert_eq!(h3.response.status, 502, "HTTP/3 status");
    assert_eq!(
        h3.response.body.as_slice(),
        b"upstream error\n",
        "HTTP/3 body"
    );
}

#[test]
fn pingora_and_http3_share_protocol_failure_response() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h2_truncated_backend(b"", None, true, false);
    let config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/protocol-fail",
            vec![make_backend(
                "protocol-failure-backend",
                format!("https://{backend_addr}"),
            )],
            Some(UpstreamTls {
                verify_certificates: false,
                strict_sni: false,
                ..UpstreamTls::default()
            }),
            "round-robin",
        ),
    )]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let request = HttpRequestSpec::get("localhost", "/protocol-fail");
    let h1 = run_http1_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/1 protocol failure response");
    let h2 = run_http2_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/2 protocol failure response");
    let h3 = harness
        .run_quic(ParityRequestSpec::get("localhost", "/protocol-fail"))
        .expect("HTTP/3 protocol failure response");

    for (protocol, response) in [("HTTP/1", &h1), ("HTTP/2", &h2)] {
        assert_eq!(response.status, 502, "{protocol} status");
        assert_eq!(
            response.body.as_slice(),
            b"upstream protocol error\n",
            "{protocol} body"
        );
    }
    assert_eq!(h3.response.status, 502, "HTTP/3 status");
    assert_eq!(
        h3.response.body.as_slice(),
        b"upstream protocol error\n",
        "HTTP/3 body"
    );
}

fn record_pingora_error_for_health(
    error: &Error,
    pool: &Arc<std::sync::RwLock<UpstreamPool>>,
    metrics: &crate::Metrics,
) -> Option<HealthTransition> {
    let proxy_error = super::error::classify_pingora_proxy_error(
        error,
        super::error::PingoraUpstreamProtocol::Http2,
        false,
    );
    let classified = classify_upstream_proxy_error(&proxy_error)?;
    let mut transition = None;
    record_passive_health_failure_unless_downstream(error, false, || {
        transition = observe_classified_backend_failure(ClassifiedBackendFailureInput {
            metrics_phase: "pingora_ingress",
            upstream_name: "api",
            backend_addr: "http://127.0.0.1:8080",
            backend_index: 0,
            upstream_pool: Some(pool),
            metrics,
            classified: &classified,
        });
    });
    transition
}

struct TestCertPair {
    cert: String,
    key: String,
    _dir: tempfile::TempDir,
}

impl TestCertPair {
    fn generate() -> Self {
        let dir = tempfile::tempdir().expect("tempdir");
        let generated = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
            .expect("self-signed cert");
        let cert = dir.path().join("cert.pem");
        let key = dir.path().join("key.pem");
        std::fs::write(&cert, generated.serialize_pem().expect("serialize cert"))
            .expect("write cert");
        std::fs::write(&key, generated.serialize_private_key_pem()).expect("write key");
        Self {
            cert: cert.display().to_string(),
            key: key.display().to_string(),
            _dir: dir,
        }
    }
}

fn pingora_listener_runtime(config: Config) -> (Arc<RuntimeBundleHandle>, ListenerRuntimeConfig) {
    validate(&config).expect("validate Pingora listener config");
    let runtime_config = RuntimeConfig::from_config(&config).expect("build runtime config");
    let listener = runtime_config
        .primary_listener_runtime_config()
        .expect("primary listener config");
    let bundle = Http3Service::build_runtime_bundle(
        "pingora-listener-lifecycle-test".to_string(),
        config.log,
        &runtime_config,
    )
    .expect("build runtime bundle");
    (Arc::new(RuntimeBundleHandle::new(bundle)), listener)
}

async fn stop_pingora_listener(task: &mut PingoraListenerTask) {
    task.request_shutdown();
    tokio::time::timeout(Duration::from_secs(5), async {
        loop {
            if let Some(result) = task.collect_finished().await {
                result.expect("Pingora listener shutdown");
                return;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("Pingora listener shutdown timeout");
    assert!(task.stopped());
}

fn connection_admission_config(
    harness: &ProtocolParityHarness,
    rate_per_sec: u32,
    burst: u32,
) -> Config {
    let mut config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/",
            vec![make_backend("backend-a", "127.0.0.1:9".to_string())],
            None,
            "round-robin",
        ),
    )]));
    config.listen.port = reserve_unused_listener_port();
    config.performance.new_connections_per_sec = rate_per_sec;
    config.performance.new_connections_burst = burst;
    config
}

fn test_connection_filter(
    runtime: &Arc<RuntimeBundleHandle>,
    listener: &ListenerRuntimeConfig,
) -> PingoraRuntimeConnectionAdmission {
    runtime
        .current()
        .shared_state
        .shared_services()
        .metrics
        .bind_worker_slot(listener.pingora_worker_slot_base);
    PingoraRuntimeConnectionAdmission {
        runtime: runtime.as_ref().clone(),
        listener_label: format!(
            "{}:{}",
            listener.listen.listen.address, listener.listen.listen.port
        ),
    }
}

#[test]
fn pingora_connection_filter_matches_http3_global_and_per_source_admission() {
    let harness = ProtocolParityHarness::new();
    let config = connection_admission_config(&harness, 1, 20);
    let (runtime, listener) = pingora_listener_runtime(config);
    let filter = test_connection_filter(&runtime, &listener);
    let sources = [
        "192.0.2.1:1000".parse::<SocketAddr>().unwrap(),
        "192.0.2.1:1001".parse::<SocketAddr>().unwrap(),
        "192.0.2.1:1002".parse::<SocketAddr>().unwrap(),
        "192.0.2.2:1000".parse::<SocketAddr>().unwrap(),
        "192.0.2.2:1001".parse::<SocketAddr>().unwrap(),
        "192.0.2.2:1002".parse::<SocketAddr>().unwrap(),
    ];
    let expected = [true, true, false, true, true, false];
    let test_runtime = tokio::runtime::Runtime::new().expect("test runtime");

    for (source, expected) in sources.into_iter().zip(expected) {
        let pingora_allowed = test_runtime.block_on(filter.should_accept(Some(&source)));
        assert_eq!(pingora_allowed, expected, "source {source}");
    }

    let global_config = connection_admission_config(&harness, 1, 2);
    let (global_runtime, global_listener) = pingora_listener_runtime(global_config);
    let global_filter = test_connection_filter(&global_runtime, &global_listener);
    assert!(test_runtime.block_on(global_filter.should_accept(None)));
    assert!(test_runtime.block_on(global_filter.should_accept(None)));
    assert!(!test_runtime.block_on(global_filter.should_accept(None)));
}

#[test]
fn pingora_worker_threads_use_worker_metric_slots_without_control_fallback() {
    let metrics = Arc::new(crate::Metrics::new(2, [String::from("route")]));
    let slots = Arc::new(PingoraWorkerSlots::new(0, 2, metrics.control_worker_slot()));
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .thread_name("impulse-pingora-worker")
        .build()
        .expect("build Pingora worker runtime");
    let barrier = Arc::new(std::sync::Barrier::new(2));

    let mut assigned_slots = runtime.block_on(async {
        let first_slots = Arc::clone(&slots);
        let first_metrics = Arc::clone(&metrics);
        let first_barrier = Arc::clone(&barrier);
        let first = tokio::spawn(async move {
            first_barrier.wait();
            first_slots.bind_current_thread(&first_metrics)
        });
        let second = tokio::spawn(async move {
            barrier.wait();
            slots.bind_current_thread(&metrics)
        });
        let (first, second) = tokio::join!(first, second);
        [first.unwrap(), second.unwrap()]
    });
    assigned_slots.sort_unstable();

    assert_eq!(assigned_slots, [0, 1]);
}

#[test]
fn pingora_request_context_increments_total_request_metrics() {
    let certs = TestCertPair::generate();
    let config = support::base_quic_test_config(
        9889,
        &certs.cert,
        &certs.key,
        HashMap::from([(
            "api".to_string(),
            make_upstream(
                "/",
                vec![make_backend("backend-a", "127.0.0.1:9".to_string())],
                None,
                "round-robin",
            ),
        )]),
    );
    let (runtime, listener) = pingora_listener_runtime(config);
    let metrics = Arc::clone(&runtime.current().shared_state.shared_services().metrics);
    metrics.bind_worker_slot(listener.pingora_worker_slot_base);
    let service = PingoraEdgeRequestService {
        runtime: runtime.as_ref().clone(),
        drain: Arc::new(PingoraDrainState::default()),
    };

    let context = service.new_ctx();
    let rendered = metrics.render_prometheus();

    assert!(rendered.contains("impulse_requests_total 1\n"));
    assert!(rendered.contains(&format!(
        "impulse_worker_requests_total{{worker=\"worker-0\",listener=\"listener-{}@{}:{}\",protocol=\"http1+http2\"}} 1\n",
        listener.listen.index,
        listener.listen.listen.address,
        listener.listen.listen.port,
    )));
    drop(context);
}

#[test]
fn pingora_admission_permits_release_on_completion_and_context_drop() {
    let certs = TestCertPair::generate();
    let config = support::base_quic_test_config(
        9889,
        &certs.cert,
        &certs.key,
        HashMap::from([(
            "api".to_string(),
            make_upstream(
                "/api",
                vec![make_backend("backend-a", "127.0.0.1:9".to_string())],
                None,
                "round-robin",
            ),
        )]),
    );
    let (runtime, _) = pingora_listener_runtime(config);
    let generation = runtime.current();
    let state = generation.shared_state.generation_state();
    let global = Arc::clone(&state.global_inflight);
    let upstream = Arc::clone(&state.upstream_inflight[0]);
    let global_capacity = global.available_permits();
    let upstream_capacity = upstream.available_permits();
    let adaptive = Arc::clone(&state.resilience.adaptive_admission);
    let route_id = state
        .identities
        .route_id("api")
        .expect("api route identity");
    let upstream_id = state
        .identities
        .upstream_id("api")
        .expect("api upstream identity");
    let service = PingoraEdgeRequestService {
        runtime: runtime.as_ref().clone(),
        drain: Arc::new(PingoraDrainState::default()),
    };

    let mut completed_context = service.new_ctx();
    completed_context._admission_permits = Some(
        super::acquire_pingora_admission_permits(&state, route_id, upstream_id)
            .expect("admission permits"),
    );
    assert_eq!(adaptive.inflight(), 1);
    assert_eq!(global.available_permits(), global_capacity - 1);
    assert_eq!(upstream.available_permits(), upstream_capacity - 1);
    assert!(completed_context.completion.complete());
    completed_context.release_admission_permits();
    assert_eq!(adaptive.inflight(), 0);
    assert_eq!(global.available_permits(), global_capacity);
    assert_eq!(upstream.available_permits(), upstream_capacity);

    let mut cancelled_context = service.new_ctx();
    cancelled_context._admission_permits = Some(
        super::acquire_pingora_admission_permits(&state, route_id, upstream_id)
            .expect("admission permits"),
    );
    assert_eq!(adaptive.inflight(), 1);
    drop(cancelled_context);
    assert_eq!(adaptive.inflight(), 0);
    assert_eq!(global.available_permits(), global_capacity);
    assert_eq!(upstream.available_permits(), upstream_capacity);
}

#[test]
fn pingora_h1_h2_admission_rejections_match_h3() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_static_backend(b"ok\n");
    let mut h3_config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/api",
            vec![make_backend("backend-a", backend_addr.to_string())],
            None,
            "round-robin",
        ),
    )]));
    h3_config.resilience.adaptive_admission.enabled = true;
    h3_config.resilience.adaptive_admission.min_limit = 1;
    h3_config.resilience.adaptive_admission.max_limit = Some(1);
    h3_config.resilience.brownout.enabled = false;

    let mut pingora_config = h3_config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(h3_config)
        .expect("start HTTP/3 ingress");

    let pingora_adaptive = _pingora.adaptive_admission();
    let _pingora_load = pingora_adaptive
        .try_acquire()
        .expect("hold adaptive admission permit for Pingora");
    let request = HttpRequestSpec::get("localhost", "/api/items");
    let h1 = run_http1_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/1 overload response");
    let h2 = run_http2_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/2 overload response");

    let h3_adaptive = harness
        .adaptive_admission()
        .expect("HTTP/3 adaptive admission state");
    let _h3_load = h3_adaptive
        .try_acquire()
        .expect("hold adaptive admission permit for HTTP/3");
    let h3 = harness
        .run_quic(ParityRequestSpec {
            method: request.method,
            authority: request.authority,
            path: request.path,
            headers: request.headers,
            body: request.body,
            user_agent: request.user_agent,
            selected_response_headers: &["retry-after"],
        })
        .expect("HTTP/3 overload response");

    let expected_body = b"adaptive admission overload\n";
    for (protocol, response) in [("HTTP/1", &h1), ("HTTP/2", &h2)] {
        assert_eq!(response.status, 503, "{protocol} status");
        assert_eq!(response.body.as_slice(), expected_body, "{protocol} body");
        assert_eq!(
            response.header("retry-after"),
            Some("1"),
            "{protocol} retry"
        );
    }
    assert_eq!(h3.response.status, 503, "HTTP/3 status");
    assert_eq!(h3.response.body.as_slice(), expected_body, "HTTP/3 body");
    assert_eq!(
        h3.response
            .selected_headers
            .iter()
            .find(|(name, _)| name.eq_ignore_ascii_case("retry-after"))
            .map(|(_, value)| value.as_str()),
        Some("1"),
        "HTTP/3 retry-after"
    );
}

#[cfg(feature = "scoped-rate-limit")]
#[test]
fn pingora_and_http3_share_scoped_rate_limit_outcomes() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_static_backend(b"ok\n");
    let upstream = make_upstream(
        "/api",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    let mut config = harness.make_config(HashMap::from([("api".to_string(), upstream)]));
    config.resilience.scoped_rate_limits.push(ScopedRateLimit {
        name: "api-route-limit".to_string(),
        scope: ScopedRateLimitScope::Route,
        requests_per_sec: 1,
        burst: 1,
        key: None,
        route_allowlist: vec!["api".to_string()],
        idle_ttl_secs: 60,
        missing_identity: Default::default(),
        max_identities: 1_024,
        overflow: Default::default(),
    });

    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let request = ParityRequestSpec {
        method: "GET",
        authority: "localhost",
        path: "/api/items",
        headers: &[],
        body: None,
        user_agent: "impulse-policy-parity-test",
        selected_response_headers: &["retry-after"],
    };

    let (first_pingora, first_http3) = protocol_pair(&harness, pingora_addr, request);
    assert_eq!(first_pingora, first_http3);
    assert_eq!(first_pingora.status, 200, "first request should pass");

    let (limited_pingora, limited_http3) = protocol_pair(&harness, pingora_addr, request);
    assert_eq!(limited_pingora, limited_http3);
    assert_eq!(
        limited_pingora.status, 429,
        "second request should be limited"
    );
    assert_eq!(limited_pingora.body, b"request rate limited\n");
    assert_eq!(selected_header(&limited_pingora, "retry-after"), Some("1"));
}

#[test]
fn worker_metric_protocol_labels_distinguish_sharded_http3_execution_units() {
    let certs = TestCertPair::generate();
    let mut config = support::base_quic_test_config(
        9889,
        &certs.cert,
        &certs.key,
        HashMap::from([(
            "api".to_string(),
            make_upstream(
                "/",
                vec![make_backend("backend-a", "127.0.0.1:9".to_string())],
                None,
                "round-robin",
            ),
        )]),
    );
    config.performance.worker_threads = 4;
    config.performance.worker_threads_explicit = true;
    config.performance.packet_shards_per_worker = 2;
    let (runtime, listener) = pingora_listener_runtime(config);
    let metrics = runtime
        .current()
        .shared_state
        .shared_services()
        .metrics
        .render_prometheus();
    let listener_identity = format!(
        "listener-{}@{}:{}",
        listener.listen.index, listener.listen.listen.address, listener.listen.listen.port
    );

    assert!(
        metrics.contains(&format!(
            "worker=\"worker-0\",listener=\"{listener_identity}\",protocol=\"http1+http2\""
        )),
        "Pingora worker identity has the wrong protocol: {metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "worker=\"worker-0-dispatcher\",listener=\"{listener_identity}\",protocol=\"http3\""
        )),
        "HTTP/3 dispatcher identity is missing: {metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "worker=\"worker-0-shard-0\",listener=\"{listener_identity}\",protocol=\"http3\""
        )),
        "HTTP/3 shard 0 identity is missing: {metrics}"
    );
    assert!(
        metrics.contains(&format!(
            "worker=\"worker-0-shard-1\",listener=\"{listener_identity}\",protocol=\"http3\""
        )),
        "HTTP/3 shard 1 identity is missing: {metrics}"
    );
}

#[test]
fn pingora_keepalive_pool_does_not_exceed_global_capacity() {
    let topology = RuntimeDataPlaneTopology {
        cpu_capacity: 4,
        listener_count: 2,
        pingora_listener_groups: 2,
        http3_listener_groups: 0,
        configured_worker_threads: 4,
        worker_threads_explicit: true,
        automatic_worker_budget: 4,
        worker_budget: 4,
        file_descriptor_worker_capacity: None,
        effective_worker_budget: 4,
        listener_workers: [2usize, 2]
            .into_iter()
            .enumerate()
            .map(
                |(listener_index, pingora_workers)| RuntimeListenerWorkerAllocation {
                    listener_index,
                    pingora_workers,
                    http3_workers: 0,
                    http3_worker_slot_base: 0,
                    pingora_worker_slot_base: listener_index * 2,
                },
            )
            .collect(),
    };

    let (effective, per_worker) = topology.distribute_pingora_idle_capacity(3);
    assert_eq!(per_worker, vec![1, 0]);
    assert_eq!(effective, 2);
    assert!(effective <= 3);

    let (effective, per_worker) = topology.distribute_pingora_idle_capacity(7);
    assert_eq!(per_worker, vec![2, 1]);
    assert_eq!(effective, 6);
    assert!(effective <= 7);

    let (effective, per_worker) = topology.distribute_pingora_idle_capacity(1);
    assert_eq!(per_worker, vec![0, 0]);
    assert_eq!(effective, 0);
}

#[test]
fn pingora_connection_filter_applies_reloaded_generation_limits() {
    let harness = ProtocolParityHarness::new();
    let config = connection_admission_config(&harness, 1, 5);
    let (runtime, listener) = pingora_listener_runtime(config.clone());
    let filter = test_connection_filter(&runtime, &listener);
    let test_runtime = tokio::runtime::Runtime::new().expect("test runtime");
    assert!(test_runtime.block_on(filter.should_accept(None)));

    let mut reloaded = config;
    reloaded.performance.new_connections_burst = 2;
    let runtime_config = RuntimeConfig::from_config(&reloaded).expect("reload runtime config");
    let mut bundle = Http3Service::build_runtime_bundle(
        "pingora-connection-admission-reload-test".to_string(),
        reloaded.log,
        &runtime_config,
    )
    .expect("reload runtime bundle");
    bundle.generation = runtime.current().generation + 1;
    runtime
        .replace(bundle)
        .expect("activate reloaded generation");

    assert!(test_runtime.block_on(filter.should_accept(None)));
    assert!(test_runtime.block_on(filter.should_accept(None)));
    assert!(!test_runtime.block_on(filter.should_accept(None)));
}

#[test]
fn pingora_connection_filter_rejects_before_tls_negotiation() {
    if !local_listener_bind_available() {
        return;
    }

    let harness = ProtocolParityHarness::new();
    let config = connection_admission_config(&harness, 1, 1);
    let (service, addr) = PingoraTestService::start(config).expect("start Pingora ingress");
    let before = service.metrics_text();
    let _connections = (0..3)
        .map(|_| {
            let mut connection = TcpStream::connect_timeout(&addr, Duration::from_millis(500))
                .expect("connect to Pingora listener");
            connection
                .set_read_timeout(Some(Duration::from_millis(500)))
                .expect("set read timeout");
            let _ = connection.write_all(b"not a TLS client hello");
            connection
        })
        .collect::<Vec<_>>();
    let mut rejected = 0;
    for _ in 0..50 {
        rejected = metric_delta(
            &before,
            &service.metrics_text(),
            "impulse_ingress_rate_limited_total ",
        );
        if rejected > 0 {
            break;
        }
        std::thread::sleep(Duration::from_millis(10));
    }
    assert!(
        rejected >= 1,
        "at least one TCP connection must be rejected by the pre-TLS filter"
    );
}

#[test]
fn pingora_listener_activation_replacement_rollback_drain_and_shutdown() {
    if !local_listener_bind_available() {
        return;
    }

    let harness = ProtocolParityHarness::new();
    let mut config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/",
            vec![make_backend("backend-a", "127.0.0.1:9".to_string())],
            None,
            "round-robin",
        ),
    )]));
    config.listen.port = reserve_unused_listener_port();
    let active_addr = SocketAddr::from(([127, 0, 0, 1], config.listen.port));
    let (runtime, active_config) = pingora_listener_runtime(config);
    let mut replacement_config = active_config.clone();
    replacement_config.listen.listen.port = reserve_unused_listener_port();
    let replacement_addr =
        SocketAddr::from(([127, 0, 0, 1], replacement_config.listen.listen.port));

    tokio::runtime::Runtime::new()
        .expect("test runtime")
        .block_on(async {
            let mut active =
                spawn_pingora_ingress_listener(Arc::clone(&runtime), active_config.clone())
                    .expect("activate Pingora listener");
            active
                .wait_until_ready()
                .await
                .expect("active listener ready");

            let mut replacement =
                spawn_pingora_ingress_listener(Arc::clone(&runtime), replacement_config.clone())
                    .expect("activate replacement listener");
            replacement
                .wait_until_ready()
                .await
                .expect("replacement listener ready");
            assert!(TcpStream::connect_timeout(&active_addr, Duration::from_millis(100)).is_ok());
            assert!(
                TcpStream::connect_timeout(&replacement_addr, Duration::from_millis(100)).is_ok()
            );

            assert_eq!(
                active
                    .drain(Duration::from_secs(5))
                    .await
                    .expect("drain replaced listener"),
                0
            );
            assert!(
                TcpStream::connect_timeout(&replacement_addr, Duration::from_millis(100)).is_ok()
            );

            let mut invalid_candidate = active_config.clone();
            invalid_candidate.listen.tls.default_identity.cert_path =
                "/missing/pingora-listener-cert.pem".to_string();
            assert!(
                spawn_pingora_ingress_listener(Arc::clone(&runtime), invalid_candidate).is_err()
            );
            assert!(
                TcpStream::connect_timeout(&replacement_addr, Duration::from_millis(100)).is_ok(),
                "failed activation must leave the replacement listener active"
            );

            let mut rollback = spawn_pingora_ingress_listener(Arc::clone(&runtime), active_config)
                .expect("restore rollback listener");
            rollback
                .wait_until_ready()
                .await
                .expect("rollback listener ready");
            assert_eq!(
                replacement
                    .drain(Duration::from_secs(5))
                    .await
                    .expect("drain replacement listener"),
                0
            );
            assert!(TcpStream::connect_timeout(&active_addr, Duration::from_millis(100)).is_ok());

            stop_pingora_listener(&mut rollback).await;
            std::net::TcpListener::bind(active_addr).expect("shutdown releases listener bind");
        });
}

#[cfg(feature = "api-key-auth")]
#[test]
fn pingora_and_http3_share_request_contracts() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_backend(|request| async move {
        let body = request
            .into_body()
            .collect()
            .await
            .expect("collect backend request body")
            .to_bytes();
        let body = if body.is_empty() {
            bytes::Bytes::from_static(b"parity ok\n")
        } else {
            body
        };
        Ok::<_, std::convert::Infallible>(
            hyper::Response::builder()
                .status(200)
                .header("x-parity", "ok")
                .body(http_body_util::Full::new(body))
                .expect("backend response"),
        )
    });

    let mut upstream = make_upstream(
        "/api",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    upstream.auth = RouteAuth {
        api_key: Some(ApiKeyAuth {
            header_name: "x-api-key".to_string(),
            keys: vec!["edge-key".to_string()],
        }),
        ..RouteAuth::default()
    };
    let config = harness.make_config(HashMap::from([("api".to_string(), upstream)]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    assert_protocol_parity(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/api",
            headers: &[],
            body: None,
            user_agent: "impulse-pingora-parity-test",
            selected_response_headers: &["www-authenticate"],
        },
    );
    assert_protocol_parity(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "POST",
            authority: "localhost",
            path: "/api/items",
            headers: &[("x-api-key", "edge-key")],
            body: Some(b"streamed request body"),
            user_agent: "impulse-pingora-parity-test",
            selected_response_headers: &["x-parity"],
        },
    );
    assert_protocol_parity(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/missing",
            headers: &[],
            body: None,
            user_agent: "impulse-pingora-parity-test",
            selected_response_headers: &[],
        },
    );
}

fn route_decision_header_values(enabled: bool, expose_header: bool) -> [Option<String>; 3] {
    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_backend(|_request| async move {
        Ok::<_, std::convert::Infallible>(
            hyper::Response::builder()
                .status(http::StatusCode::OK)
                .header("x-impulse-route-decision", "backend-spoof")
                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                    b"ok\n",
                )))
                .expect("backend response"),
        )
    });
    let upstream = make_upstream(
        "/api",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    let mut config = harness.make_config(HashMap::from([("api".to_string(), upstream)]));
    config.observability.routing.enabled = enabled;
    config.observability.routing.expose_header = expose_header;
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let request = HttpRequestSpec {
        method: "GET",
        authority: "localhost",
        path: "/api/item",
        headers: &[],
        body: None,
        user_agent: "impulse-route-decision-header-test",
    };
    let h1 = run_http1_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/1 response")
        .header("x-impulse-route-decision")
        .map(str::to_owned);
    let h2 = run_http2_request_to(pingora_addr, harness.cert_path(), request)
        .expect("HTTP/2 response")
        .header("x-impulse-route-decision")
        .map(str::to_owned);
    let h3 = harness
        .run_quic(ParityRequestSpec {
            method: request.method,
            authority: request.authority,
            path: request.path,
            headers: request.headers,
            body: request.body,
            user_agent: request.user_agent,
            selected_response_headers: &["x-impulse-route-decision"],
        })
        .expect("HTTP/3 response");
    [
        h1,
        h2,
        selected_header(&h3.response, "x-impulse-route-decision").map(str::to_owned),
    ]
}

#[test]
fn route_decision_header_is_protected_and_suppressed_across_protocols() {
    if !local_listener_bind_available() {
        return;
    }

    let exposed = route_decision_header_values(true, true);
    assert!(exposed.iter().all(Option::is_some), "{exposed:?}");
    assert!(
        exposed
            .iter()
            .all(|value| value.as_deref() != Some("backend-spoof")),
        "backend value overrode the route decision: {exposed:?}"
    );
    assert_eq!(exposed[0], exposed[1], "HTTP/1 and HTTP/2 differ");
    assert_eq!(exposed[1], exposed[2], "HTTP/2 and HTTP/3 differ");

    for (enabled, expose_header) in [(false, true), (true, false)] {
        let suppressed = route_decision_header_values(enabled, expose_header);
        assert_eq!(
            suppressed,
            [None, None, None],
            "enabled={enabled}, expose_header={expose_header}"
        );
    }
}

#[test]
fn pingora_and_http3_match_canonical_request_header_sanitization() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_backend(|request| async move {
        let present = |name| request.headers().contains_key(name);
        let request_id = request
            .headers()
            .get("x-request-id")
            .and_then(|value| value.to_str().ok());
        let body = format!(
            "connection={}\n\
             keep-alive={}\n\
             proxy-connection={}\n\
             proxy-authenticate={}\n\
             proxy-authorization={}\n\
             x-secret={}\n\
             x-canonical-hop={}\n\
             x-keep={}\n\
             request-id={}\n\
             client-request-id={}\n\
             traceparent={}\n",
            present("connection"),
            present("keep-alive"),
            present("proxy-connection"),
            present("proxy-authenticate"),
            present("proxy-authorization"),
            present("x-secret"),
            present("x-canonical-hop"),
            present("x-keep"),
            request_id.is_some(),
            request_id == Some("client-request-id"),
            present("traceparent"),
        );
        Ok::<_, std::convert::Infallible>(hyper::Response::new(http_body_util::Full::new(
            bytes::Bytes::from(body),
        )))
    });
    let upstream = make_upstream(
        "/headers",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    let config = harness.make_config(HashMap::from([("api".to_string(), upstream)]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let headers = &[
        (
            "connection",
            "keep-alive, x-secret, x-canonical-hop, x-request-id, traceparent",
        ),
        ("keep-alive", "timeout=5"),
        ("proxy-connection", "keep-alive"),
        ("proxy-authenticate", "Basic realm=\"private\""),
        ("proxy-authorization", "Basic dXNlcjpwYXNz"),
        ("x-secret", "drop-me"),
        ("x-canonical-hop", "drop-me-too"),
        ("x-keep", "preserve-me"),
        ("x-request-id", "client-request-id"),
        (
            "traceparent",
            "00-aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa-bbbbbbbbbbbbbbbb-01",
        ),
    ];
    let pingora = run_http1_request_to(
        pingora_addr,
        harness.cert_path(),
        HttpRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/headers",
            headers,
            body: None,
            user_agent: "impulse-request-sanitization-test",
        },
    )
    .expect("Pingora HTTP/1 response");
    let http3 = harness
        .run_quic(ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/headers",
            headers,
            body: None,
            user_agent: "impulse-request-sanitization-test",
            selected_response_headers: &[],
        })
        .expect("HTTP/3 response");

    assert_eq!(pingora.status, http3.response.status);
    assert_eq!(pingora.body, http3.response.body);
    assert_eq!(
        String::from_utf8_lossy(&pingora.body),
        concat!(
            "connection=false\n",
            "keep-alive=false\n",
            "proxy-connection=false\n",
            "proxy-authenticate=false\n",
            "proxy-authorization=false\n",
            "x-secret=false\n",
            "x-canonical-hop=false\n",
            "x-keep=true\n",
            "request-id=true\n",
            "client-request-id=false\n",
            "traceparent=false\n",
        )
    );
}

#[cfg(feature = "response-compression")]
#[test]
fn pingora_and_http3_match_response_compression_contracts() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_backend(|request| async move {
        let (status, body, content_encoding) = match request.uri().path() {
            "/bodyless" => (http::StatusCode::NO_CONTENT, bytes::Bytes::new(), None),
            "/preencoded" => (
                http::StatusCode::OK,
                bytes::Bytes::from_static(b"already encoded"),
                Some("gzip"),
            ),
            "/too-large" => (
                http::StatusCode::OK,
                bytes::Bytes::from(vec![b'a'; 256]),
                None,
            ),
            _ => (
                http::StatusCode::OK,
                bytes::Bytes::from(vec![b'a'; 96]),
                None,
            ),
        };
        let mut response = hyper::Response::builder()
            .status(status)
            .header(http::header::CONTENT_TYPE, "text/plain")
            .header(http::header::CONTENT_LENGTH, body.len().to_string());
        if let Some(content_encoding) = content_encoding {
            response = response.header(http::header::CONTENT_ENCODING, content_encoding);
        }
        Ok::<_, std::convert::Infallible>(
            response
                .body(http_body_util::Full::new(body))
                .expect("backend response"),
        )
    });

    let mut upstream = make_upstream(
        "/",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    upstream.compression = ResponseCompression {
        enabled: true,
        minimum_size_bytes: 1,
    };
    let mut config = harness.make_config(HashMap::from([("api".to_string(), upstream)]));
    config.performance.max_response_body_bytes = 128;
    config.performance.unknown_length_response_prebuffer_bytes = 128;
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (_pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 ingress");

    let compression_headers = &["content-encoding", "vary"];
    let gzip_headers = &["content-encoding", "content-length", "vary"];
    let (pingora, http3) = protocol_pair(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/compress",
            headers: &[("accept-encoding", "gzip")],
            body: None,
            user_agent: "impulse-compression-parity-test",
            selected_response_headers: gzip_headers,
        },
    );
    assert_eq!(pingora, http3);
    assert_eq!(selected_header(&pingora, "content-encoding"), Some("gzip"));
    assert!(
        selected_header(&pingora, "vary")
            .is_some_and(|value| value.eq_ignore_ascii_case("accept-encoding"))
    );
    assert_eq!(selected_header(&pingora, "content-length"), None);
    assert_ne!(pingora.body, vec![b'a'; 96]);

    for (method, path, headers) in [
        ("GET", "/compress", &[("accept-encoding", "identity")][..]),
        (
            "GET",
            "/compress",
            &[("accept-encoding", "gzip"), ("range", "bytes=0-15")][..],
        ),
        ("HEAD", "/compress", &[("accept-encoding", "gzip")][..]),
        ("GET", "/bodyless", &[("accept-encoding", "gzip")][..]),
    ] {
        let (pingora, http3) = protocol_pair(
            &harness,
            pingora_addr,
            ParityRequestSpec {
                method,
                authority: "localhost",
                path,
                headers,
                body: None,
                user_agent: "impulse-compression-parity-test",
                selected_response_headers: compression_headers,
            },
        );
        assert_eq!(pingora, http3, "{method} {path}");
        assert_eq!(
            selected_header(&pingora, "content-encoding"),
            None,
            "{method} {path} must bypass compression"
        );
        if method == "HEAD" || path == "/bodyless" {
            assert!(pingora.body.is_empty(), "{method} {path} must be bodyless");
        }
    }

    let (pingora, http3) = protocol_pair(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/preencoded",
            headers: &[("accept-encoding", "gzip")],
            body: None,
            user_agent: "impulse-compression-parity-test",
            selected_response_headers: compression_headers,
        },
    );
    assert_eq!(pingora, http3);
    assert_eq!(selected_header(&pingora, "content-encoding"), Some("gzip"));
    assert_eq!(pingora.body, b"already encoded".to_vec());

    let (pingora, http3) = protocol_pair(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/too-large",
            headers: &[("accept-encoding", "gzip")],
            body: None,
            user_agent: "impulse-compression-parity-test",
            selected_response_headers: compression_headers,
        },
    );
    assert_eq!(pingora, http3);
    assert_eq!(
        pingora.status,
        http::StatusCode::SERVICE_UNAVAILABLE.as_u16()
    );
}

#[cfg(feature = "api-key-auth")]
#[test]
fn passthrough_and_full_route_execution_preserve_response_behavior() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_handler = |_request: hyper::Request<hyper::body::Incoming>| async move {
        Ok::<_, std::convert::Infallible>(
            hyper::Response::builder()
                .status(http::StatusCode::CREATED)
                .header(http::header::CONTENT_TYPE, "text/plain")
                .header(http::header::CACHE_CONTROL, "no-store")
                .header("x-parity", "same")
                .body(http_body_util::Full::new(bytes::Bytes::from_static(
                    b"same backend response\n",
                )))
                .expect("backend response"),
        )
    };
    // Each upstream needs its own backend address; the validator rejects sharing one.
    let plain_backend_addr = harness.start_h1_backend(backend_handler);
    let full_backend_addr = harness.start_h1_backend(backend_handler);
    let passthrough = make_upstream(
        "/plain",
        vec![make_backend(
            "backend-plain",
            plain_backend_addr.to_string(),
        )],
        None,
        "round-robin",
    );
    let mut full = make_upstream(
        "/full",
        vec![make_backend("backend-full", full_backend_addr.to_string())],
        None,
        "round-robin",
    );
    full.auth = RouteAuth {
        api_key: Some(ApiKeyAuth {
            header_name: "x-api-key".to_string(),
            keys: vec!["edge-key".to_string()],
        }),
        ..RouteAuth::default()
    };
    full.cache = ResponseCache {
        enabled: true,
        max_bytes: 4096,
        max_entries: 4,
        max_object_bytes: 1024,
        max_ttl_secs: 60,
    };
    full.compression = ResponseCompression {
        enabled: true,
        minimum_size_bytes: 4096,
    };

    let config = harness.make_config(HashMap::from([
        ("passthrough".to_string(), passthrough),
        ("full".to_string(), full),
    ]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (pingora_service, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora parity ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 parity ingress");

    let generation = pingora_service.runtime_bundle.current();
    let generation_state = generation.shared_state.generation_state();
    let route_execution_classes = &generation_state.route_execution_classes;
    let passthrough_id = generation_state
        .identities
        .upstream_id("passthrough")
        .expect("passthrough upstream identity");
    let full_id = generation_state
        .identities
        .upstream_id("full")
        .expect("full upstream identity");
    assert_eq!(
        route_execution_classes.get(passthrough_id.get() as usize),
        Some(&RouteExecutionClass::Passthrough)
    );
    assert_eq!(
        route_execution_classes.get(full_id.get() as usize),
        Some(&RouteExecutionClass::Full)
    );

    // `content-length` is intentionally not compared: HTTP/3 response normalization
    // strips it by design, so it legitimately differs between Pingora and HTTP/3.
    let selected_response_headers = [
        "cache-control",
        "content-encoding",
        "content-type",
        "vary",
        "x-parity",
    ];
    let request_headers = [("x-api-key", "edge-key")];
    let (plain_pingora, plain_http3) = protocol_pair(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/plain/resource",
            headers: &request_headers,
            body: None,
            user_agent: "impulse-execution-parity-test",
            selected_response_headers: &selected_response_headers,
        },
    );
    let (full_pingora, full_http3) = protocol_pair(
        &harness,
        pingora_addr,
        ParityRequestSpec {
            method: "GET",
            authority: "localhost",
            path: "/full/resource",
            headers: &request_headers,
            body: None,
            user_agent: "impulse-execution-parity-test",
            selected_response_headers: &selected_response_headers,
        },
    );

    assert_eq!(plain_pingora, plain_http3);
    assert_eq!(full_pingora, full_http3);
    assert_eq!(plain_pingora, full_pingora);
}

/// A Pingora ingress with two routes backed by the same handler: `/plain` is a
/// passthrough route (no plugins) and `/full` runs full response processing
/// (API-key auth, cache and compression).
struct RouteClassIngress {
    harness: ProtocolParityHarness,
    // Keeps the ingress and its runtime alive for the duration of the test.
    _service: PingoraTestService,
    addr: SocketAddr,
}

fn start_route_class_ingress<F, Fut>(backend_handler: F) -> RouteClassIngress
where
    F: Fn(hyper::Request<hyper::body::Incoming>) -> Fut + Copy + Send + Sync + 'static,
    Fut: std::future::Future<
            Output = Result<
                hyper::Response<http_body_util::Full<bytes::Bytes>>,
                std::convert::Infallible,
            >,
        > + Send
        + 'static,
{
    let mut harness = ProtocolParityHarness::new();
    // Each upstream needs its own backend address; the validator rejects sharing one.
    let plain_backend_addr = harness.start_h1_backend(backend_handler);
    let full_backend_addr = harness.start_h1_backend(backend_handler);
    let passthrough = make_upstream(
        "/plain",
        vec![make_backend(
            "backend-plain",
            plain_backend_addr.to_string(),
        )],
        None,
        "round-robin",
    );
    let mut full = make_upstream(
        "/full",
        vec![make_backend("backend-full", full_backend_addr.to_string())],
        None,
        "round-robin",
    );
    full.auth = RouteAuth {
        api_key: Some(ApiKeyAuth {
            header_name: "x-api-key".to_string(),
            keys: vec!["edge-key".to_string()],
        }),
        ..RouteAuth::default()
    };
    full.cache = ResponseCache {
        enabled: true,
        max_bytes: 4096,
        max_entries: 4,
        max_object_bytes: 1024,
        max_ttl_secs: 60,
    };
    full.compression = ResponseCompression {
        enabled: true,
        minimum_size_bytes: 4096,
    };

    let config = harness.make_config(HashMap::from([
        ("passthrough".to_string(), passthrough),
        ("full".to_string(), full),
    ]));
    let mut pingora_config = config;
    pingora_config.listen.port = reserve_unused_listener_port();
    let (service, addr) = PingoraTestService::start(pingora_config).expect("start Pingora ingress");

    let generation = service.runtime_bundle.current();
    let generation_state = generation.shared_state.generation_state();
    let class_of = |name: &str| {
        let id = generation_state
            .identities
            .upstream_id(name)
            .expect("upstream identity");
        generation_state
            .route_execution_classes
            .get(id.get() as usize)
            .copied()
    };
    assert_eq!(
        class_of("passthrough"),
        Some(RouteExecutionClass::Passthrough)
    );
    assert_eq!(class_of("full"), Some(RouteExecutionClass::Full));
    drop(generation);

    RouteClassIngress {
        harness,
        _service: service,
        addr,
    }
}

impl RouteClassIngress {
    fn get_over_http2(&self, path: &str) -> support::request_path::HttpResponse {
        run_http2_request_to(
            self.addr,
            self.harness.cert_path(),
            HttpRequestSpec {
                method: "GET",
                authority: "localhost",
                path,
                headers: &[("x-api-key", "edge-key")],
                body: None,
                user_agent: "impulse-route-class-test",
            },
        )
        .unwrap_or_else(|err| panic!("{path}: request failed: {err}"))
    }
}

fn has_response_header(response: &support::request_path::HttpResponse, name: &str) -> bool {
    response
        .headers
        .iter()
        .any(|(header, _)| header.eq_ignore_ascii_case(name))
}

/// Hop-by-hop response headers from a backend must never reach the client, on
/// the cheap passthrough route class as well as on routes that run full response
/// processing. Pingora only strips hop-by-hop headers on requests, so this relies
/// on Impulse's own response normalization running for every route class.
#[cfg(feature = "api-key-auth")]
#[test]
fn pingora_response_hop_by_hop_headers_are_stripped_on_every_route_class() {
    if !local_listener_bind_available() {
        return;
    }

    let ingress = start_route_class_ingress(
        |_request: hyper::Request<hyper::body::Incoming>| async move {
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "text/plain")
                    .header("keep-alive", "timeout=5")
                    .header("proxy-authenticate", "Basic realm=\"upstream\"")
                    .header("x-parity", "same")
                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                        b"ok\n",
                    )))
                    .expect("backend response"),
            )
        },
    );

    for path in ["/plain/resource", "/full/resource"] {
        let response = ingress.get_over_http2(path);
        assert_eq!(response.status, http::StatusCode::OK, "{path}: status");
        assert!(
            has_response_header(&response, "x-parity"),
            "{path}: end-to-end header was dropped"
        );
        assert!(
            !has_response_header(&response, "keep-alive"),
            "{path}: hop-by-hop `keep-alive` reached the client"
        );
        assert!(
            !has_response_header(&response, "proxy-authenticate"),
            "{path}: hop-by-hop `proxy-authenticate` reached the client"
        );
    }
}

/// A backend must not be able to advertise its own alternative service to
/// clients. Pingora serves HTTP/1.1 and HTTP/2 alike, so the `alt-svc` strip has
/// to hold for an HTTP/2 client on every route class, not just for HTTP/1.
#[cfg(feature = "api-key-auth")]
#[test]
fn pingora_http2_response_strips_backend_alt_svc_on_every_route_class() {
    if !local_listener_bind_available() {
        return;
    }

    const BACKEND_ALT_SVC: &str = "h3=\":8443\"; ma=60; backend-advertised";
    let ingress = start_route_class_ingress(
        |_request: hyper::Request<hyper::body::Incoming>| async move {
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .status(http::StatusCode::OK)
                    .header(http::header::CONTENT_TYPE, "text/plain")
                    .header("alt-svc", BACKEND_ALT_SVC)
                    .header("x-parity", "same")
                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                        b"ok\n",
                    )))
                    .expect("backend response"),
            )
        },
    );

    for path in ["/plain/resource", "/full/resource"] {
        let response = ingress.get_over_http2(path);
        assert_eq!(response.status, http::StatusCode::OK, "{path}: status");
        assert!(
            has_response_header(&response, "x-parity"),
            "{path}: end-to-end header was dropped"
        );
        // Checked by value, so a future Impulse-owned `alt-svc` advertisement would
        // not trip this test; only the backend's own value must never get through.
        assert!(
            !response.headers.iter().any(|(name, value)| {
                name.eq_ignore_ascii_case("alt-svc") && value.contains("backend-advertised")
            }),
            "{path}: the backend's `alt-svc` reached an HTTP/2 client"
        );
    }
}

/// Pingora normalizes every downstream response, HTTP/1.1 and HTTP/2 alike, with
/// one shared set of constraints. `alt-svc` is only stripped when those constraints
/// name the HTTP/1 protocol, so this pins that choice: switching HTTP/2 to its own
/// protocol value must keep stripping `alt-svc`.
#[test]
fn pingora_response_constraints_strip_alt_svc_for_every_downstream_protocol() {
    let alt_svc = http::HeaderName::from_static("alt-svc");
    let end_to_end = http::HeaderName::from_static("x-parity");
    let headers = http::HeaderMap::new();

    for preserve_upgrade in [false, true] {
        let constraints = super::pingora_response_constraints(preserve_upgrade);
        assert!(
            impulse_bridge::response::should_strip_response_header(&alt_svc, &headers, constraints),
            "alt-svc must be stripped (preserve_upgrade={preserve_upgrade})"
        );
        assert!(
            !impulse_bridge::response::should_strip_response_header(
                &end_to_end,
                &headers,
                constraints
            ),
            "end-to-end headers must be kept (preserve_upgrade={preserve_upgrade})"
        );
    }
}

#[cfg(feature = "response-cache")]
#[test]
fn pingora_and_http3_share_bounded_response_cache_behavior() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_requests = Arc::new(AtomicUsize::new(0));
    let observed_requests = Arc::clone(&backend_requests);
    let backend_addr = harness.start_h1_backend(move |_request| {
        let observed_requests = Arc::clone(&observed_requests);
        async move {
            observed_requests.fetch_add(1, Ordering::Relaxed);
            Ok::<_, std::convert::Infallible>(
                hyper::Response::builder()
                    .status(200)
                    .header(http::header::CACHE_CONTROL, "public, max-age=60")
                    .body(http_body_util::Full::new(bytes::Bytes::from_static(
                        b"cached response\n",
                    )))
                    .expect("cacheable backend response"),
            )
        }
    });
    let mut upstream = make_upstream(
        "/cache",
        vec![make_backend("backend-a", backend_addr.to_string())],
        None,
        "round-robin",
    );
    upstream.cache = ResponseCache {
        enabled: true,
        max_bytes: 4096,
        max_entries: 4,
        max_object_bytes: 1024,
        max_ttl_secs: 60,
    };
    let config = harness.make_config(HashMap::from([("cache".to_string(), upstream)]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (pingora_service, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora cache ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 cache ingress");

    let request = ParityRequestSpec::get("localhost", "/cache/object");
    let first = protocol_pair(&harness, pingora_addr, request);
    assert_eq!(first.0, first.1);
    assert_eq!(backend_requests.load(Ordering::Relaxed), 2);

    let second = protocol_pair(&harness, pingora_addr, request);
    assert_eq!(second, first);
    assert_eq!(
        backend_requests.load(Ordering::Relaxed),
        2,
        "each ingress must serve its second request from the shared cache contract"
    );
    assert!(
        pingora_service
            .metrics_text()
            .contains("impulse_response_cache_outcomes_total{outcome=\"hit\"} 1\n")
    );
    let http3_metrics = harness.metrics_text().expect("HTTP/3 cache metrics");
    assert!(http3_metrics.contains("impulse_response_cache_outcomes_total{outcome=\"hit\"} 1\n"));
}

#[test]
fn pingora_and_http3_use_published_discovery_membership() {
    if !local_listener_bind_available() {
        return;
    }

    let mut harness = ProtocolParityHarness::new();
    let backend_addr = harness.start_h1_static_backend(b"discovered backend\n");
    let backend_host = "backend.final-runtime.test";
    let configured_address = format!("http://{backend_host}:{}", backend_addr.port());
    let config = harness.make_config(HashMap::from([(
        "api".to_string(),
        make_upstream(
            "/",
            vec![make_backend("discovered", configured_address.clone())],
            None,
            "round-robin",
        ),
    )]));
    let mut pingora_config = config.clone();
    pingora_config.listen.port = reserve_unused_listener_port();
    let (pingora, pingora_addr) =
        PingoraTestService::start(pingora_config).expect("start Pingora discovery ingress");
    harness
        .start_listener(config)
        .expect("start HTTP/3 discovery ingress");

    let pingora_generation = pingora.runtime_bundle.current();
    let pingora_discovery = (
        pingora_generation
            .shared_state
            .shared_services()
            .backend_dns_resolver
            .clone(),
        Arc::clone(
            &pingora_generation
                .shared_state
                .generation_state()
                .pingora_load_balancing,
        ),
    );
    let http3_discovery = harness
        .discovery_runtime()
        .expect("HTTP/3 discovery runtime");
    for (backend_dns_resolver, pingora_load_balancing) in [pingora_discovery, http3_discovery] {
        backend_dns_resolver.set_host_addrs(backend_host, [SocketAddr::new(backend_addr.ip(), 0)]);
        pingora
            ._runtime
            .block_on(
                pingora_load_balancing
                    .publish_dns_result(&configured_address, Ok(vec![backend_addr])),
            )
            .expect("publish discovered backend membership");
    }

    assert_protocol_parity(
        &harness,
        pingora_addr,
        ParityRequestSpec::get("localhost", "/discovered"),
    );
}

fn metric_delta(before: &str, after: &str, prefix: &str) -> u64 {
    fn counter(metrics: &str, prefix: &str) -> u64 {
        metrics
            .lines()
            .find_map(|line| line.strip_prefix(prefix))
            .and_then(|value| value.parse::<u64>().ok())
            .unwrap_or_else(|| panic!("missing metrics counter `{prefix}`"))
    }

    counter(after, prefix).saturating_sub(counter(before, prefix))
}

fn selected_header<'a>(response: &'a ParityResponseSnapshot, name: &str) -> Option<&'a str> {
    response
        .selected_headers
        .iter()
        .find_map(|(header, value)| header.eq_ignore_ascii_case(name).then_some(value.as_str()))
}

fn assert_protocol_parity(
    harness: &ProtocolParityHarness,
    pingora_addr: SocketAddr,
    request: ParityRequestSpec<'_>,
) {
    let (pingora, quic) = protocol_pair(harness, pingora_addr, request);
    assert_eq!(pingora, quic);
}

fn protocol_pair(
    harness: &ProtocolParityHarness,
    pingora_addr: SocketAddr,
    request: ParityRequestSpec<'_>,
) -> (ParityResponseSnapshot, ParityResponseSnapshot) {
    let quic = harness.run_quic(request).expect("HTTP/3 parity response");
    let pingora = run_http2_request_to(
        pingora_addr,
        harness.cert_path(),
        HttpRequestSpec {
            method: request.method,
            authority: request.authority,
            path: request.path,
            headers: request.headers,
            body: request.body,
            user_agent: request.user_agent,
        },
    )
    .map(|response| snapshot(response, request.selected_response_headers))
    .expect("Pingora parity response");

    (pingora, quic.response)
}

fn snapshot(
    response: support::request_path::HttpResponse,
    selected_response_headers: &[&str],
) -> ParityResponseSnapshot {
    let mut selected_headers = response
        .headers
        .into_iter()
        .filter(|(name, _)| {
            selected_response_headers
                .iter()
                .any(|selected| name.eq_ignore_ascii_case(selected))
        })
        .collect::<Vec<_>>();
    selected_headers.sort_by(|left, right| {
        left.0
            .to_ascii_lowercase()
            .cmp(&right.0.to_ascii_lowercase())
            .then_with(|| left.1.cmp(&right.1))
    });
    let mut trailers = response.trailers;
    trailers.sort();

    ParityResponseSnapshot {
        status: response.status,
        body: response.body,
        selected_headers,
        trailers,
    }
}
