use super::*;

#[test]
fn server_rotates_scids_for_active_connection() {
    const REQUEST_COUNT: usize = 12;

    if !local_listener_bind_available() {
        return;
    }
    let dir = tempdir().expect("failed to create temp dir");
    let (cert, key) = write_test_certs(&dir);
    let rt = tokio::runtime::Runtime::new().expect("runtime");
    let backend_addr = rt.block_on(start_h2_backend("ok\n"));
    let config = make_config(0, cert, key, backend_addr.to_string());
    let listener = Arc::new(Mutex::new(
        Http3Service::new(config).expect("failed to create listener"),
    ));
    let addr = listener
        .lock()
        .expect("listener lock")
        .socket
        .local_addr()
        .unwrap();

    let stop = Arc::new(AtomicBool::new(false));
    let stop_flag = stop.clone();
    let listener_task = listener.clone();

    let handle = thread::spawn(move || {
        while !stop_flag.load(Ordering::Relaxed) {
            if let Ok(mut guard) = listener_task.lock() {
                guard.poll();
            }
        }
    });

    let (max_spare_dcids, completed_requests) =
        run_h3_client_multiple_requests(addr, REQUEST_COUNT).expect("client requests failed");

    stop.store(true, Ordering::Relaxed);
    let _ = handle.join();

    let listener_guard = listener.lock().expect("listener lock");
    let rotations = listener_guard
        .metrics
        .scid_rotations
        .load(Ordering::Relaxed);

    assert!(
        max_spare_dcids > 0,
        "client never observed additional destination CIDs"
    );
    assert_eq!(
        completed_requests, REQUEST_COUNT,
        "connection lookup failed before all requests completed"
    );
    assert!(rotations > 0, "server did not rotate any SCID");
    assert_eq!(
        listener_guard.connections().len(),
        1,
        "requests should continue using the registered connection"
    );
    let (primary, connection) = listener_guard
        .connections()
        .iter()
        .next()
        .expect("registered connection");
    assert_eq!(
        listener_guard.peer_routes().get(&connection.peer_address),
        Some(primary),
        "peer lookup must resolve to the registered connection"
    );
    assert_cid_sync_invariants(&listener_guard);
}
