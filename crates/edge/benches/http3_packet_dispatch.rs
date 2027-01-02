use std::{
    fs,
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
const BURST_SIZE: usize = 32;

struct NoopWorker {
    processed: Arc<AtomicUsize>,
    processing_delay: Duration,
}

impl PacketWorker for NoopWorker {
    fn process_datagram(
        &mut self,
        _peer: std::net::SocketAddr,
        _local: std::net::SocketAddr,
        _packet: &mut [u8],
    ) {
        if !self.processing_delay.is_zero() {
            let deadline = Instant::now() + self.processing_delay;
            while Instant::now() < deadline {
                std::hint::spin_loop();
            }
        }
        self.processed.fetch_add(1, Ordering::Relaxed);
    }

    fn poll(&mut self) {}
    fn poll_idle(&mut self) {}
    fn drain_with_active_polls(&mut self) {}
    fn drain_with_idle_polls(&mut self) {}
}

#[derive(Default)]
struct DispatchObserver {
    pool_misses: AtomicUsize,
    queue_drops: AtomicUsize,
    queue_drop_bytes: AtomicUsize,
    queue_bytes_peak: AtomicUsize,
}

impl PacketWorkerObserver for DispatchObserver {
    fn bind_worker_slot(&self, _worker_slot: usize) {}
    fn record_queue_drop(&self, packet_bytes: usize) {
        self.queue_drops.fetch_add(1, Ordering::Relaxed);
        self.queue_drop_bytes
            .fetch_add(packet_bytes, Ordering::Relaxed);
    }
    fn record_packet_buffer_pool_miss(&self) {
        self.pool_misses.fetch_add(1, Ordering::Relaxed);
    }
    fn set_queue_bytes(&self, queued_bytes: usize) {
        self.queue_bytes_peak
            .fetch_max(queued_bytes, Ordering::Relaxed);
    }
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
    let rss_before_kib = proc_status_kib("VmRSS");

    let server = UdpSocket::bind("127.0.0.1:0").expect("bind burst packet dispatcher");
    server
        .set_read_timeout(Some(Duration::from_millis(5)))
        .expect("set dispatcher read timeout");
    let server_addr = server.local_addr().expect("dispatcher address");
    let client = UdpSocket::bind("127.0.0.1:0").expect("bind burst benchmark client");
    let processed = Arc::new(AtomicUsize::new(0));
    let observer = Arc::new(DispatchObserver::default());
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
            move |_| {
                Ok(NoopWorker {
                    processed: Arc::clone(&processed),
                    processing_delay: Duration::from_micros(50),
                })
            }
        },
        Arc::clone(&observer),
        shutdown.clone(),
    )
    .expect("spawn burst dispatcher and workers");
    let packet = vec![0x40; 1_200];
    let rss_after_pool_kib = proc_status_kib("VmRSS");
    group.throughput(Throughput::Elements(BURST_SIZE as u64));
    group.bench_function(BenchmarkId::new("bursty_copy_pressure", 1_200), |bencher| {
        bencher.iter(|| {
            let before = processed.load(Ordering::Relaxed);
            for _ in 0..BURST_SIZE {
                client
                    .send_to(black_box(&packet), server_addr)
                    .expect("send burst datagram");
            }
            let target = before + BURST_SIZE;
            let deadline = Instant::now() + Duration::from_secs(2);
            while processed.load(Ordering::Relaxed) < target {
                assert!(Instant::now() < deadline, "dispatcher lost burst packets");
                thread::yield_now();
            }
        });
    });
    let rss_after_burst_kib = proc_status_kib("VmRSS");
    let hwm_after_burst_kib = proc_status_kib("VmHWM");
    eprintln!(
        "burst_profile packet_bytes=1200 burst_size={BURST_SIZE} processing_delay_us=50 pool_misses={} packets={} miss_ratio={:.3} queue_drops={} queue_drop_bytes={} queue_bytes_peak={} rss_before_kib={rss_before_kib:?} rss_after_pool_kib={rss_after_pool_kib:?} rss_after_burst_kib={rss_after_burst_kib:?} hwm_after_burst_kib={hwm_after_burst_kib:?}",
        observer.pool_misses.load(Ordering::Relaxed),
        processed.load(Ordering::Relaxed),
        observer.pool_misses.load(Ordering::Relaxed) as f64
            / processed.load(Ordering::Relaxed).max(1) as f64,
        observer.queue_drops.load(Ordering::Relaxed),
        observer.queue_drop_bytes.load(Ordering::Relaxed),
        observer.queue_bytes_peak.load(Ordering::Relaxed),
    );
    shutdown.store(true, Ordering::Relaxed);
    for handle in handles {
        handle
            .join()
            .expect("burst dispatcher thread")
            .expect("burst dispatcher result");
    }

    for packet_bytes in [1_200, 1_450, 16 * 1024] {
        let server = UdpSocket::bind("127.0.0.1:0").expect("bind packet dispatcher");
        server
            .set_read_timeout(Some(Duration::from_millis(5)))
            .expect("set dispatcher read timeout");
        let server_addr = server.local_addr().expect("dispatcher address");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind benchmark client");
        let processed = Arc::new(AtomicUsize::new(0));
        let shutdown = ShutdownSignal::new();
        let observer = Arc::new(DispatchObserver::default());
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
                move |_| {
                    Ok(NoopWorker {
                        processed: Arc::clone(&processed),
                        processing_delay: Duration::ZERO,
                    })
                }
            },
            Arc::clone(&observer),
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
        eprintln!(
            "reuse_profile packet_bytes={packet_bytes} pool_misses={} queue_drops={} queue_drop_bytes={} queue_bytes_peak={}",
            observer.pool_misses.load(Ordering::Relaxed),
            observer.queue_drops.load(Ordering::Relaxed),
            observer.queue_drop_bytes.load(Ordering::Relaxed),
            observer.queue_bytes_peak.load(Ordering::Relaxed),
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

fn proc_status_kib(field: &str) -> Option<usize> {
    fs::read_to_string("/proc/self/status")
        .ok()?
        .lines()
        .find(|line| line.starts_with(field))?
        .split_whitespace()
        .nth(1)?
        .parse()
        .ok()
}

criterion_group!(benches, benchmark_packet_dispatch);
criterion_main!(benches);
