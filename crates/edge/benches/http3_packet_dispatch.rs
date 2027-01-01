use std::{
    net::UdpSocket,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

use criterion::{BenchmarkId, Criterion, Throughput, black_box, criterion_group, criterion_main};
use impulse_config::runtime::{RuntimeDataPlaneTopology, WorkerAffinity};
use impulse_http3_ingress::{
    ListenerWorkerGroupConfig, PacketWorker, PacketWorkerObserver, ShutdownSignal,
    spawn_packet_worker_group,
};

const QUEUE_BYTES: usize = 32 * 1024 * 1024;
// Match the dispatcher pool capacity to keep these samples on the reuse path.
const BATCH_SIZE: usize = 8;

struct NoopWorker(Arc<AtomicUsize>);

impl PacketWorker for NoopWorker {
    fn process_datagram(
        &mut self,
        _peer: std::net::SocketAddr,
        _local: std::net::SocketAddr,
        _packet: &mut [u8],
    ) {
        self.0.fetch_add(1, Ordering::Relaxed);
    }

    fn poll(&mut self) {}
    fn poll_idle(&mut self) {}
    fn drain_with_active_polls(&mut self) {}
    fn drain_with_idle_polls(&mut self) {}
}

struct NoopObserver;

impl PacketWorkerObserver for NoopObserver {
    fn bind_worker_slot(&self, _worker_slot: usize) {}
    fn record_queue_drop(&self, _packet_bytes: usize) {}
    fn set_queue_bytes(&self, _queued_bytes: usize) {}
}

fn benchmark_packet_dispatch(criterion: &mut Criterion) {
    let topology = RuntimeDataPlaneTopology {
        cpu_capacity: 1,
        listener_count: 1,
        pingora_listener_groups: 0,
        http3_listener_groups: 1,
        configured_worker_threads: 1,
        worker_threads_explicit: true,
        automatic_worker_budget: 1,
        worker_budget: 1,
        file_descriptor_worker_capacity: None,
        effective_worker_budget: 1,
        listener_workers: Vec::new(),
    };
    let worker_affinity = WorkerAffinity::from_topology(&topology, 2);
    let mut group = criterion.benchmark_group("http3/packet_dispatch_noop");

    for packet_bytes in [1_200, 1_450, 16 * 1024] {
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind packet dispatcher");
        server
            .set_read_timeout(Some(Duration::from_millis(5)))
            .expect("set dispatcher read timeout");
        let server_addr = server.local_addr().expect("dispatcher address");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind benchmark client");
        let processed = Arc::new(AtomicUsize::new(0));
        let shutdown = ShutdownSignal::new();
        let handles = spawn_packet_worker_group(
            &ListenerWorkerGroupConfig {
                worker_count: 1,
                shard_count: 2,
                reuseport: false,
                shard_queue_capacity: 1_024,
                shard_queue_max_bytes: QUEUE_BYTES,
                pin_http3_workers: false,
                worker_slot_base: 0,
            },
            vec![server],
            worker_affinity.clone(),
            {
                let processed = Arc::clone(&processed);
                move |_| Ok(NoopWorker(Arc::clone(&processed)))
            },
            Arc::new(NoopObserver),
            shutdown.clone(),
        )
        .expect("spawn packet dispatcher and workers");
        let packet = vec![0x40; packet_bytes];

        group.throughput(Throughput::Bytes((packet_bytes * BATCH_SIZE) as u64));
        group.bench_function(
            BenchmarkId::new("loopback_batch", packet_bytes),
            |bencher| {
                bencher.iter(|| {
                    let before = processed.load(Ordering::Relaxed);
                    for _ in 0..BATCH_SIZE {
                        client
                            .send_to(black_box(&packet), server_addr)
                            .expect("send benchmark datagram");
                    }
                    let target = before + BATCH_SIZE;
                    let deadline = Instant::now() + Duration::from_secs(2);
                    while processed.load(Ordering::Relaxed) < target {
                        assert!(
                            Instant::now() < deadline,
                            "dispatcher lost benchmark packets"
                        );
                        thread::yield_now();
                    }
                });
            },
        );

        shutdown.store(true, Ordering::Relaxed);
        for handle in handles {
            handle
                .join()
                .expect("dispatcher thread")
                .expect("dispatcher result");
        }
    }

    group.finish();
}

criterion_group!(benches, benchmark_packet_dispatch);
criterion_main!(benches);
