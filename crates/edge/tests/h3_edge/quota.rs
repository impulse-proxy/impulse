use impulse_config::config::{
    DistributedQuotaPolicy, DistributedQuotaSelector, DistributedQuotaWindow, QuotaCounterBackend,
    QuotaEnforcementMode, QuotaPolicyConfig,
};

use super::*;

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quota_is_consumed_once_before_http3_admission() {
    if !local_listener_bind_available() {
        return;
    }

    let backend_requests = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let backend_request_count = Arc::clone(&backend_requests);
    let backend_addr = start_h2_backend_service(move |_req| {
        backend_request_count.fetch_add(1, Ordering::Relaxed);
        async move { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from_static(b"ok")))) }
    })
    .await;

    let dir = tempdir().expect("tempdir");
    let (cert, key) = write_test_certs(&dir);
    let mut config = make_config(0, cert, key, backend_addr.to_string());
    config.resilience.quota = QuotaPolicyConfig {
        enabled: true,
        enforcement: QuotaEnforcementMode::Enforce,
        backend: QuotaCounterBackend::InMemory {
            key_prefix: "http3-quota-once".to_string(),
        },
        policies: vec![DistributedQuotaPolicy {
            name: "one-request".to_string(),
            route_allowlist: vec!["test_pool".to_string()],
            selector: DistributedQuotaSelector {
                route: true,
                ..Default::default()
            },
            burst: Some(DistributedQuotaWindow {
                requests: 1,
                window_secs: 60,
            }),
            sustained: None,
        }],
        ..Default::default()
    };

    let listener = Http3Service::new(config).expect("listener");
    let (addr, stop, handle) = spawn_listener_loop(listener);
    let first = run_h3_client_request(addr, "GET", "/", &[], None).expect("first response");
    let second = run_h3_client_request(addr, "GET", "/", &[], None).expect("second response");
    stop_listener_loop(stop, handle);

    assert_eq!(first.status, 200);
    assert_eq!(second.status, 429);
    assert_eq!(backend_requests.load(Ordering::Relaxed), 1);
}
