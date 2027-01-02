#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::{
    collections::HashMap,
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc, Mutex, OnceLock, RwLock,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use impulse_config::runtime::{WorkerAffinity, http3_execution_units_per_worker};
#[cfg(unix)]
use mio::{Events, Interest, Poll, Token, Waker, unix::SourceFd};

const MAX_DATAGRAM_SIZE_BYTES: usize = 65_535;
// ponytail: 8 buffers cap retained memory at 512 KiB per dispatcher.
// Raise only if profiling shows pool misses matter.
const PACKET_BUFFER_POOL_CAPACITY: usize = 8;
const ROUTE_CID_MARKER: u8 = 0xf3;
const ROUTE_CID_PREFIX_BYTES: usize = 9;
const QUIC_VERSION_1: u32 = 1;
const QUIC_VERSION_2: u32 = 0x6b33_43cf;
const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;
#[cfg(unix)]
const SOCKET_TOKEN: Token = Token(0);
#[cfg(unix)]
const WAKE_TOKEN: Token = Token(1);

fn poll_timeout(has_in_flight_requests: bool) -> Duration {
    if has_in_flight_requests {
        Duration::from_millis(1)
    } else {
        Duration::from_millis(50)
    }
}

#[derive(Clone, Debug, Default)]
pub struct ShutdownSignal(Arc<AtomicBool>);

impl ShutdownSignal {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn load(&self, ordering: Ordering) -> bool {
        self.0.load(ordering)
    }

    pub fn store(&self, value: bool, ordering: Ordering) {
        self.0.store(value, ordering);
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ListenerWorkerGroupConfig {
    pub worker_count: usize,
    pub shard_count: usize,
    pub reuseport: bool,
    pub shard_queue_capacity: usize,
    pub shard_queue_max_bytes: usize,
    pub pin_http3_workers: bool,
    pub worker_slot_base: usize,
}

pub trait PacketWorker: 'static {
    fn process_datagram(&mut self, peer: SocketAddr, local_addr: SocketAddr, packet: &mut [u8]);
    fn poll(&mut self);
    fn poll_idle(&mut self);
    fn drain_with_active_polls(&mut self);
    fn drain_with_idle_polls(&mut self);
    fn set_packet_route_id(&mut self, _route_id: PacketRouteId) {}
    fn set_shard_wake_signal(&mut self, _signal: ShardWakeSignal) {}
    fn has_in_flight_requests(&self) -> bool {
        false
    }
}

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct PacketRouteId(u64);

impl PacketRouteId {
    fn next() -> Self {
        static NEXT_ROUTE_ID: AtomicU64 = AtomicU64::new(1);
        Self(NEXT_ROUTE_ID.fetch_add(1, Ordering::Relaxed))
    }

    pub fn encode_into_cid(self, cid: &mut [u8]) -> bool {
        if cid.len() < ROUTE_CID_PREFIX_BYTES {
            return false;
        }
        cid[0] = ROUTE_CID_MARKER;
        cid[1..ROUTE_CID_PREFIX_BYTES].copy_from_slice(&self.0.to_be_bytes());
        true
    }

    pub fn from_cid(cid: &[u8]) -> Option<Self> {
        if cid.len() < ROUTE_CID_PREFIX_BYTES || cid[0] != ROUTE_CID_MARKER {
            return None;
        }
        let bytes: [u8; size_of::<u64>()] = cid[1..ROUTE_CID_PREFIX_BYTES].try_into().ok()?;
        Some(Self(u64::from_be_bytes(bytes)))
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PacketRouteHint {
    Encoded(PacketRouteId),
    Unrouted,
}

pub fn packet_route_hint(packet: &[u8]) -> PacketRouteHint {
    let Some(first_byte) = packet.first() else {
        return PacketRouteHint::Unrouted;
    };
    let dcid = if first_byte & 0x80 != 0 {
        let Some(version_bytes) = packet
            .get(1..5)
            .and_then(|bytes| <[u8; 4]>::try_from(bytes).ok())
        else {
            return PacketRouteHint::Unrouted;
        };
        let version = u32::from_be_bytes(version_bytes);
        let handshake_type = match version {
            QUIC_VERSION_1 => 0x20,
            QUIC_VERSION_2 => 0x30,
            _ => return PacketRouteHint::Unrouted,
        };
        if first_byte & 0x30 != handshake_type {
            return PacketRouteHint::Unrouted;
        }
        let Some(dcid_len) = packet.get(5).copied().map(usize::from) else {
            return PacketRouteHint::Unrouted;
        };
        let start = 6usize;
        let Some(end) = start.checked_add(dcid_len) else {
            return PacketRouteHint::Unrouted;
        };
        let Some(dcid) = packet.get(start..end) else {
            return PacketRouteHint::Unrouted;
        };
        dcid
    } else {
        let Some(end) = 1usize.checked_add(ROUTE_CID_PREFIX_BYTES) else {
            return PacketRouteHint::Unrouted;
        };
        let Some(dcid) = packet.get(1..end) else {
            return PacketRouteHint::Unrouted;
        };
        dcid
    };
    PacketRouteId::from_cid(dcid)
        .map(PacketRouteHint::Encoded)
        .unwrap_or(PacketRouteHint::Unrouted)
}

pub trait PacketWorkerObserver: Send + Sync + 'static {
    fn bind_worker_slot(&self, worker_slot: usize);
    fn record_queue_drop(&self, packet_bytes: usize);
    fn record_packet_buffer_pool_miss(&self) {}
    fn set_queue_bytes(&self, queued_bytes: usize);
}

#[derive(Clone)]
pub struct ShardWakeSignal {
    thread: thread::Thread,
    generation: Arc<AtomicUsize>,
    #[cfg(unix)]
    poll_waker: Option<Arc<Waker>>,
}

impl ShardWakeSignal {
    pub fn current() -> Self {
        Self {
            thread: thread::current(),
            generation: Arc::new(AtomicUsize::new(0)),
            #[cfg(unix)]
            poll_waker: None,
        }
    }

    #[cfg(unix)]
    fn with_poll_waker(poll: &Poll) -> std::io::Result<Self> {
        Ok(Self {
            thread: thread::current(),
            generation: Arc::new(AtomicUsize::new(0)),
            poll_waker: Some(Arc::new(Waker::new(poll.registry(), WAKE_TOKEN)?)),
        })
    }

    pub fn wake(&self) {
        self.generation.fetch_add(1, Ordering::Release);
        #[cfg(unix)]
        if let Some(poll_waker) = &self.poll_waker {
            let _ = poll_waker.wake();
        }
        self.thread.unpark();
    }

    fn generation(&self) -> usize {
        self.generation.load(Ordering::Acquire)
    }
}

fn has_new_wake(signal: &ShardWakeSignal, observed_generation: &mut usize) -> bool {
    let current_generation = signal.generation();
    if current_generation == *observed_generation {
        return false;
    }
    *observed_generation = current_generation;
    true
}

fn should_poll_idle(
    signal: &ShardWakeSignal,
    observed_generation: &mut usize,
    idle_timeout: Duration,
) -> bool {
    if has_new_wake(signal, observed_generation) {
        return true;
    }

    let wait_started = Instant::now();
    thread::park_timeout(idle_timeout);
    let timed_out = wait_started.elapsed() >= idle_timeout;
    has_new_wake(signal, observed_generation) || timed_out
}

struct IngressPacket {
    peer: SocketAddr,
    local_addr: SocketAddr,
    buffer: PacketBuffer,
    length: usize,
}

struct PacketBuffer {
    bytes: Vec<u8>,
    return_to: Option<Arc<PacketBufferPool>>,
}

struct PacketBufferPool {
    buffers: Mutex<Vec<Vec<u8>>>,
    capacity: usize,
}

impl PacketBufferPool {
    fn new(capacity: usize) -> Self {
        let mut buffers = Vec::with_capacity(capacity);
        for _ in 0..capacity {
            buffers.push(vec![0; MAX_DATAGRAM_SIZE_BYTES]);
        }
        Self {
            buffers: Mutex::new(buffers),
            capacity,
        }
    }

    fn take(self: &Arc<Self>) -> Option<PacketBuffer> {
        let bytes = self
            .buffers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .pop()?;
        Some(PacketBuffer {
            bytes,
            return_to: Some(Arc::clone(self)),
        })
    }

    fn put(&self, bytes: Vec<u8>) {
        let mut buffers = self
            .buffers
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if buffers.len() < self.capacity {
            buffers.push(bytes);
        }
    }
}

impl Drop for PacketBuffer {
    fn drop(&mut self) {
        if let Some(return_to) = &self.return_to {
            return_to.put(std::mem::take(&mut self.bytes));
        }
    }
}

struct WorkerThreadRuntime<F, O> {
    worker_idx: usize,
    worker_slot_base: usize,
    pin_http3_workers: bool,
    worker_affinity: WorkerAffinity,
    socket: UdpSocket,
    factory: Arc<F>,
    observer: Arc<O>,
    shutdown: ShutdownSignal,
}

#[derive(Clone)]
struct PacketRouteTarget {
    sender: SyncSender<IngressPacket>,
    queue_bytes: Arc<AtomicUsize>,
    group_queue_bytes: Arc<AtomicUsize>,
    queue_max_bytes: usize,
    local_addr: SocketAddr,
    thread: Arc<OnceLock<thread::Thread>>,
    observer: Arc<dyn PacketWorkerObserver>,
}

fn packet_route_targets() -> &'static RwLock<HashMap<PacketRouteId, PacketRouteTarget>> {
    // Process-wide routing keeps CIDs valid across reuseport sockets and overlapping reloads.
    static TARGETS: OnceLock<RwLock<HashMap<PacketRouteId, PacketRouteTarget>>> = OnceLock::new();
    TARGETS.get_or_init(|| RwLock::new(HashMap::new()))
}

struct RouteRegistration(PacketRouteId);

impl Drop for RouteRegistration {
    fn drop(&mut self) {
        packet_route_targets()
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .remove(&self.0);
    }
}

pub fn spawn_packet_worker_group<F, W, O>(
    config: &ListenerWorkerGroupConfig,
    sockets: Vec<UdpSocket>,
    worker_affinity: WorkerAffinity,
    factory: F,
    observer: Arc<O>,
    shutdown: ShutdownSignal,
) -> Result<Vec<thread::JoinHandle<Result<(), String>>>, String>
where
    F: Fn(UdpSocket) -> Result<W, String> + Send + Sync + 'static,
    W: PacketWorker,
    O: PacketWorkerObserver,
{
    let shard_count = config.shard_count.max(1);
    if config.reuseport || sockets.len() > 1 || shard_count > 1 {
        return spawn_routed_packet_worker_group(
            config,
            sockets,
            worker_affinity,
            factory,
            observer,
            shutdown,
        );
    }

    let factory = Arc::new(factory);
    let mut worker_handles = Vec::with_capacity(sockets.len());
    let execution_units_per_worker = http3_execution_units_per_worker(shard_count);
    for (socket_idx, socket) in sockets.into_iter().enumerate() {
        let worker_slot_base = config
            .worker_slot_base
            .saturating_add(socket_idx.saturating_mul(execution_units_per_worker));
        let worker_idx = worker_slot_base / execution_units_per_worker;
        let thread_name = format!("impulse-data-plane-{worker_idx}");
        let worker_runtime = WorkerThreadRuntime {
            worker_idx,
            worker_slot_base,
            pin_http3_workers: config.pin_http3_workers,
            worker_affinity: worker_affinity.clone(),
            socket,
            factory: Arc::clone(&factory),
            observer: Arc::clone(&observer),
            shutdown: shutdown.clone(),
        };
        let handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || run_single_packet_worker(worker_runtime))
            .map_err(|error| format!("failed to spawn worker {worker_idx}: {error}"))?;
        worker_handles.push(handle);
    }
    Ok(worker_handles)
}

struct RoutedWorkerTask {
    worker_idx: usize,
    shard_idx: usize,
    worker_slot: usize,
    route_id: PacketRouteId,
    socket: UdpSocket,
    receiver: mpsc::Receiver<IngressPacket>,
    queue_bytes: Arc<AtomicUsize>,
    group_queue_bytes: Arc<AtomicUsize>,
    route_thread: Arc<OnceLock<thread::Thread>>,
    observer: Arc<dyn PacketWorkerObserver>,
    shutdown: ShutdownSignal,
    pin_http3_workers: bool,
    worker_affinity: WorkerAffinity,
}

fn spawn_routed_packet_worker_group<F, W, O>(
    config: &ListenerWorkerGroupConfig,
    sockets: Vec<UdpSocket>,
    worker_affinity: WorkerAffinity,
    factory: F,
    observer: Arc<O>,
    shutdown: ShutdownSignal,
) -> Result<Vec<thread::JoinHandle<Result<(), String>>>, String>
where
    F: Fn(UdpSocket) -> Result<W, String> + Send + Sync + 'static,
    W: PacketWorker,
    O: PacketWorkerObserver,
{
    let factory = Arc::new(factory);
    let shard_count = config.shard_count.max(1);
    let execution_units_per_worker = http3_execution_units_per_worker(shard_count);
    let mut tasks = Vec::with_capacity(sockets.len().saturating_mul(shard_count));
    let mut targets = Vec::with_capacity(sockets.len().saturating_mul(shard_count));
    let mut dispatchers = Vec::with_capacity(sockets.len());
    let group_queue_bytes = Arc::new(AtomicUsize::new(0));

    for (worker_idx, socket) in sockets.into_iter().enumerate() {
        let worker_slot_base = config
            .worker_slot_base
            .saturating_add(worker_idx.saturating_mul(execution_units_per_worker));
        let local_addr = socket
            .local_addr()
            .map_err(|error| format!("worker {worker_idx} local_addr failed: {error}"))?;
        for shard_idx in 0..shard_count {
            let worker_slot = worker_slot_base.saturating_add(1).saturating_add(shard_idx);
            let shard_socket = socket.try_clone().map_err(|error| {
                format!("worker {worker_idx} shard {shard_idx} socket clone failed: {error}")
            })?;
            let route_id = PacketRouteId::next();
            let queue_bytes = Arc::new(AtomicUsize::new(0));
            let (sender, receiver) = mpsc::sync_channel(config.shard_queue_capacity.max(1));
            let thread = Arc::new(OnceLock::new());
            let target = PacketRouteTarget {
                sender,
                queue_bytes: Arc::clone(&queue_bytes),
                group_queue_bytes: Arc::clone(&group_queue_bytes),
                queue_max_bytes: config.shard_queue_max_bytes.max(1),
                local_addr,
                thread: Arc::clone(&thread),
                observer: Arc::clone(&observer) as Arc<dyn PacketWorkerObserver>,
            };
            targets.push(target);
            tasks.push(RoutedWorkerTask {
                worker_idx,
                shard_idx,
                worker_slot,
                route_id,
                socket: shard_socket,
                receiver,
                queue_bytes,
                group_queue_bytes: Arc::clone(&group_queue_bytes),
                route_thread: thread,
                observer: Arc::clone(&observer) as Arc<dyn PacketWorkerObserver>,
                shutdown: shutdown.clone(),
                pin_http3_workers: config.pin_http3_workers,
                worker_affinity: worker_affinity.clone(),
            });
        }
        dispatchers.push((
            worker_idx,
            worker_slot_base,
            socket,
            local_addr,
            Arc::new(PacketBufferPool::new(PACKET_BUFFER_POOL_CAPACITY)),
        ));
    }

    let route_ids = tasks.iter().map(|task| task.route_id).collect::<Vec<_>>();
    {
        let mut registered = packet_route_targets()
            .write()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for (task, target) in tasks.iter().zip(&targets) {
            registered.insert(task.route_id, target.clone());
        }
    }

    let mut handles = Vec::with_capacity(tasks.len().saturating_add(dispatchers.len()));
    for task in tasks {
        let factory = Arc::clone(&factory);
        let observer = Arc::clone(&task.observer);
        let thread_shutdown = task.shutdown.clone();
        let spawn_failure_shutdown = task.shutdown.clone();
        let thread_slot = Arc::clone(&task.route_thread);
        let handle = thread::Builder::new()
            .name(format!(
                "impulse-data-plane-{}-shard-{}",
                task.worker_idx, task.shard_idx
            ))
            .spawn(move || -> Result<(), String> {
                let _registration = RouteRegistration(task.route_id);
                let _ = thread_slot.set(thread::current());
                maybe_pin_worker(
                    task.worker_slot,
                    task.pin_http3_workers,
                    &task.worker_affinity,
                );
                observer.bind_worker_slot(task.worker_slot);
                let wake_signal = ShardWakeSignal::current();
                let mut worker = factory(task.socket).map_err(|error| {
                    format!(
                        "worker {} shard {} init failed: {error}",
                        task.worker_idx, task.shard_idx
                    )
                })?;
                worker.set_packet_route_id(task.route_id);
                worker.set_shard_wake_signal(wake_signal.clone());
                let idle_timeout = Duration::from_millis(10);
                let mut observed_wake_generation = wake_signal.generation();
                while !thread_shutdown.load(Ordering::Relaxed) {
                    match task.receiver.try_recv() {
                        Ok(mut packet) => {
                            let packet_bytes = packet.length;
                            worker.process_datagram(
                                packet.peer,
                                packet.local_addr,
                                &mut packet.buffer.bytes[..packet.length],
                            );
                            release_shard_queue_bytes(task.queue_bytes.as_ref(), packet_bytes);
                            release_shard_queue_bytes(
                                task.group_queue_bytes.as_ref(),
                                packet_bytes,
                            );
                            observer
                                .set_queue_bytes(task.group_queue_bytes.load(Ordering::Relaxed));
                            if has_new_wake(&wake_signal, &mut observed_wake_generation) {
                                worker.poll_idle();
                            }
                        }
                        Err(TryRecvError::Empty) => {
                            if should_poll_idle(
                                &wake_signal,
                                &mut observed_wake_generation,
                                idle_timeout,
                            ) {
                                worker.poll_idle();
                            }
                        }
                        Err(TryRecvError::Disconnected) => break,
                    }
                }
                worker.drain_with_idle_polls();
                Ok(())
            })
            .map_err(|error| {
                spawn_failure_shutdown.store(true, Ordering::Relaxed);
                unregister_packet_route_targets(&route_ids);
                format!(
                    "failed to spawn worker {} shard {}: {error}",
                    task.worker_idx, task.shard_idx
                )
            })?;
        handles.push(handle);
    }

    let local_targets = Arc::new(targets);
    let pin_http3_workers = config.pin_http3_workers;
    for (worker_idx, worker_slot_base, socket, local_addr, packet_buffer_pool) in dispatchers {
        let observer = Arc::clone(&observer);
        let thread_shutdown = shutdown.clone();
        let spawn_failure_shutdown = shutdown.clone();
        let local_targets = Arc::clone(&local_targets);
        let worker_affinity = worker_affinity.clone();
        let handle = thread::Builder::new()
            .name(format!("impulse-data-plane-{worker_idx}-dispatcher"))
            .spawn(move || {
                run_packet_dispatcher(PacketDispatcher {
                    worker_idx,
                    worker_slot_base,
                    socket,
                    local_addr,
                    local_targets,
                    packet_buffer_pool,
                    observer,
                    shutdown: thread_shutdown,
                    pin_http3_workers,
                    worker_affinity,
                })
            })
            .map_err(|error| {
                spawn_failure_shutdown.store(true, Ordering::Relaxed);
                unregister_packet_route_targets(&route_ids);
                format!("failed to spawn dispatcher {worker_idx}: {error}")
            })?;
        handles.push(handle);
    }
    Ok(handles)
}

struct PacketDispatcher<O> {
    worker_idx: usize,
    worker_slot_base: usize,
    socket: UdpSocket,
    local_addr: SocketAddr,
    local_targets: Arc<Vec<PacketRouteTarget>>,
    packet_buffer_pool: Arc<PacketBufferPool>,
    observer: Arc<O>,
    shutdown: ShutdownSignal,
    pin_http3_workers: bool,
    worker_affinity: WorkerAffinity,
}

fn run_packet_dispatcher<O: PacketWorkerObserver>(
    dispatcher: PacketDispatcher<O>,
) -> Result<(), String> {
    let PacketDispatcher {
        worker_idx,
        worker_slot_base,
        socket,
        local_addr,
        local_targets,
        packet_buffer_pool,
        observer,
        shutdown,
        pin_http3_workers,
        worker_affinity,
    } = dispatcher;
    maybe_pin_worker(worker_slot_base, pin_http3_workers, &worker_affinity);
    observer.bind_worker_slot(worker_slot_base);
    let mut scratch_buffer = [0; MAX_DATAGRAM_SIZE_BYTES];
    while !shutdown.load(Ordering::Relaxed) {
        let mut buffer = packet_buffer_pool.take();
        let received = match buffer.as_mut() {
            Some(buffer) => socket.recv_from(&mut buffer.bytes),
            None => socket.recv_from(&mut scratch_buffer),
        };
        match received {
            Ok((0, _)) => {}
            Ok((length, peer)) => {
                if buffer.is_none() {
                    observer.record_packet_buffer_pool_miss();
                }
                let route_hint = match buffer.as_ref() {
                    Some(buffer) => packet_route_hint(&buffer.bytes[..length]),
                    None => packet_route_hint(&scratch_buffer[..length]),
                };
                let target = match route_hint {
                    PacketRouteHint::Encoded(route_id) => {
                        let targets = packet_route_targets()
                            .read()
                            .unwrap_or_else(|poisoned| poisoned.into_inner());
                        match targets.get(&route_id) {
                            Some(target) if target.local_addr == local_addr => Some(target.clone()),
                            Some(_) => None,
                            None => local_targets
                                .get(shard_index_for_peer(&peer, local_targets.len()))
                                .cloned(),
                        }
                    }
                    PacketRouteHint::Unrouted => local_targets
                        .get(shard_index_for_peer(&peer, local_targets.len()))
                        .cloned(),
                };
                let Some(target) = target else {
                    observer.record_queue_drop(length);
                    continue;
                };
                if !try_reserve_shard_queue_bytes(
                    target.queue_bytes.as_ref(),
                    length,
                    target.queue_max_bytes,
                ) {
                    observer.record_queue_drop(length);
                    continue;
                }
                target
                    .group_queue_bytes
                    .fetch_add(length, Ordering::Relaxed);
                let buffer = match buffer.take() {
                    Some(buffer) => buffer,
                    None => PacketBuffer {
                        bytes: scratch_buffer[..length].to_vec(),
                        return_to: None,
                    },
                };
                let packet = IngressPacket {
                    peer,
                    local_addr,
                    buffer,
                    length,
                };
                match target.sender.try_send(packet) {
                    Ok(()) => {
                        if let Some(thread) = target.thread.get() {
                            thread.unpark();
                        }
                    }
                    Err(TrySendError::Full(packet) | TrySendError::Disconnected(packet)) => {
                        release_shard_queue_bytes(target.queue_bytes.as_ref(), packet.length);
                        release_shard_queue_bytes(target.group_queue_bytes.as_ref(), packet.length);
                        observer.record_queue_drop(packet.length);
                    }
                }
                target
                    .observer
                    .set_queue_bytes(target.group_queue_bytes.load(Ordering::Relaxed));
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) => {}
            Err(error) => {
                return Err(format!("worker {worker_idx} ingress recv failed: {error}"));
            }
        }
    }
    Ok(())
}

fn unregister_packet_route_targets(route_ids: &[PacketRouteId]) {
    let mut targets = packet_route_targets()
        .write()
        .unwrap_or_else(|poisoned| poisoned.into_inner());
    for route_id in route_ids {
        targets.remove(route_id);
    }
}

fn run_single_packet_worker<F, W, O>(runtime: WorkerThreadRuntime<F, O>) -> Result<(), String>
where
    F: Fn(UdpSocket) -> Result<W, String> + Send + Sync + 'static,
    W: PacketWorker,
    O: PacketWorkerObserver,
{
    let worker_slot = runtime.worker_slot_base;
    maybe_pin_worker(
        worker_slot,
        runtime.pin_http3_workers,
        &runtime.worker_affinity,
    );
    runtime.observer.bind_worker_slot(worker_slot);
    #[cfg(unix)]
    let mut worker = {
        runtime.socket.set_nonblocking(true).map_err(|error| {
            format!(
                "worker {} nonblocking socket setup failed: {error}",
                runtime.worker_idx
            )
        })?;
        let mut poll = Poll::new()
            .map_err(|error| format!("worker {} poll setup failed: {error}", runtime.worker_idx))?;
        let mut events = Events::with_capacity(2);
        let socket_fd = runtime.socket.as_raw_fd();
        let mut socket_source = SourceFd(&socket_fd);
        poll.registry()
            .register(&mut socket_source, SOCKET_TOKEN, Interest::READABLE)
            .map_err(|error| {
                format!(
                    "worker {} socket registration failed: {error}",
                    runtime.worker_idx
                )
            })?;
        let wake_signal = ShardWakeSignal::with_poll_waker(&poll)
            .map_err(|error| format!("worker {} wake setup failed: {error}", runtime.worker_idx))?;
        let mut worker = (runtime.factory)(runtime.socket)?;
        worker.set_packet_route_id(PacketRouteId::next());
        worker.set_shard_wake_signal(wake_signal);
        while !runtime.shutdown.load(Ordering::Relaxed) {
            let timeout = poll_timeout(worker.has_in_flight_requests());
            if let Err(error) = poll.poll(&mut events, Some(timeout)) {
                if error.kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(format!(
                    "worker {} wait failed: {error}",
                    runtime.worker_idx
                ));
            }
            let mut socket_ready = false;
            let mut wake_ready = false;
            for event in &events {
                match event.token() {
                    SOCKET_TOKEN => socket_ready = true,
                    WAKE_TOKEN => wake_ready = true,
                    _ => {}
                }
            }
            if wake_ready || events.is_empty() {
                worker.poll_idle();
            }
            if socket_ready {
                worker.poll();
            }
        }
        worker
    };
    #[cfg(not(unix))]
    let mut worker = {
        let mut worker = (runtime.factory)(runtime.socket)?;
        worker.set_packet_route_id(PacketRouteId::next());
        worker.set_shard_wake_signal(ShardWakeSignal::current());
        while !runtime.shutdown.load(Ordering::Relaxed) {
            worker.poll();
        }
        worker
    };
    worker.drain_with_active_polls();
    Ok(())
}

pub fn shard_index_for_peer(peer: &SocketAddr, shard_count: usize) -> usize {
    (stable_hash_socket_addr(peer) as usize) % shard_count.max(1)
}

pub fn try_reserve_shard_queue_bytes(
    counter: &AtomicUsize,
    packet_bytes: usize,
    cap: usize,
) -> bool {
    loop {
        let current = counter.load(Ordering::Relaxed);
        let next = current.saturating_add(packet_bytes);
        if next > cap {
            return false;
        }
        if counter
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return true;
        }
    }
}

pub fn release_shard_queue_bytes(counter: &AtomicUsize, packet_bytes: usize) {
    loop {
        let current = counter.load(Ordering::Relaxed);
        let next = current.saturating_sub(packet_bytes);
        if counter
            .compare_exchange(current, next, Ordering::Relaxed, Ordering::Relaxed)
            .is_ok()
        {
            return;
        }
    }
}

fn stable_hash_socket_addr(address: &SocketAddr) -> u64 {
    match address {
        SocketAddr::V4(address) => {
            let mut bytes = [0; 7];
            bytes[0] = 4;
            bytes[1..5].copy_from_slice(&address.ip().octets());
            bytes[5..7].copy_from_slice(&address.port().to_be_bytes());
            stable_hash64(&bytes)
        }
        SocketAddr::V6(address) => {
            let mut bytes = [0; 31];
            bytes[0] = 6;
            bytes[1..17].copy_from_slice(&address.ip().octets());
            bytes[17..19].copy_from_slice(&address.port().to_be_bytes());
            bytes[19..23].copy_from_slice(&address.flowinfo().to_be_bytes());
            bytes[23..27].copy_from_slice(&address.scope_id().to_be_bytes());
            stable_hash64(&bytes)
        }
    }
}

fn stable_hash64(bytes: &[u8]) -> u64 {
    let mut hash = FNV_OFFSET_BASIS_64;
    for byte in bytes {
        hash ^= u64::from(*byte);
        hash = hash.wrapping_mul(FNV_PRIME_64);
    }
    hash
}

fn maybe_pin_worker(worker_slot: usize, pin_http3_workers: bool, worker_affinity: &WorkerAffinity) {
    if !pin_http3_workers {
        return;
    }
    worker_affinity.pin_worker_slot(worker_slot);
}

#[cfg(test)]
mod tests {
    use impulse_config::runtime::RuntimeDataPlaneTopology;

    use super::*;

    #[test]
    fn packet_route_id_round_trips_in_cid() {
        let route_id = PacketRouteId::next();
        let mut cid = [0; 16];
        assert!(route_id.encode_into_cid(&mut cid));
        assert_eq!(PacketRouteId::from_cid(&cid), Some(route_id));
        assert!(!route_id.encode_into_cid(&mut cid[..8]));
    }

    #[test]
    fn packet_route_hint_reads_long_and_short_header_cids() {
        let route_id = PacketRouteId::next();
        let mut cid = [0; 16];
        assert!(route_id.encode_into_cid(&mut cid));

        let mut long_header = vec![0xe0, 0, 0, 0, 1, cid.len() as u8];
        long_header.extend_from_slice(&cid);
        assert_eq!(
            packet_route_hint(&long_header),
            PacketRouteHint::Encoded(route_id)
        );

        let mut short_header = vec![0x40];
        short_header.extend_from_slice(&cid);
        assert_eq!(
            packet_route_hint(&short_header),
            PacketRouteHint::Encoded(route_id)
        );
    }

    #[test]
    fn packet_route_hint_leaves_initial_zero_rtt_and_malformed_packets_unrouted() {
        assert_eq!(packet_route_hint(&[]), PacketRouteHint::Unrouted);
        assert_eq!(
            packet_route_hint(&[0xc0, 0, 0, 0, 1]),
            PacketRouteHint::Unrouted
        );

        let mut initial = vec![0xc0, 0, 0, 0, 1, 4];
        initial.extend_from_slice(&[1, 2, 3, 4]);
        assert_eq!(packet_route_hint(&initial), PacketRouteHint::Unrouted);

        let mut tagged_initial = vec![0xc0, 0, 0, 0, 1, 16, ROUTE_CID_MARKER];
        tagged_initial.extend_from_slice(&[0x55; 15]);
        assert_eq!(
            packet_route_hint(&tagged_initial),
            PacketRouteHint::Unrouted
        );

        let mut tagged_zero_rtt = vec![0xd0, 0, 0, 0, 1, 16, ROUTE_CID_MARKER];
        tagged_zero_rtt.extend_from_slice(&[0x55; 15]);
        assert_eq!(
            packet_route_hint(&tagged_zero_rtt),
            PacketRouteHint::Unrouted
        );
    }

    #[test]
    fn packet_route_hint_routes_tagged_handshake_packets() {
        let route_id = PacketRouteId::next();
        let mut cid = [0x55; 16];
        assert!(route_id.encode_into_cid(&mut cid));

        let mut v1_handshake = vec![0xe0, 0, 0, 0, 1, cid.len() as u8];
        v1_handshake.extend_from_slice(&cid);
        assert_eq!(
            packet_route_hint(&v1_handshake),
            PacketRouteHint::Encoded(route_id)
        );

        let mut v2_handshake = vec![0xf0, 0x6b, 0x33, 0x43, 0xcf, cid.len() as u8];
        v2_handshake.extend_from_slice(&cid);
        assert_eq!(
            packet_route_hint(&v2_handshake),
            PacketRouteHint::Encoded(route_id)
        );
    }

    #[test]
    fn poll_timeout_tracks_whether_requests_are_in_flight() {
        assert_eq!(poll_timeout(true), Duration::from_millis(1));
        assert_eq!(poll_timeout(false), Duration::from_millis(50));
    }

    #[test]
    fn poll_timeout_returns_to_idle_after_stream_removal_or_connection_drop() {
        let active_count = Arc::new(AtomicUsize::new(0));
        let mut streams = crate::ActiveStreams::with_counter(Arc::clone(&active_count));

        // Completion, reset, timeout, and rejection all remove their stream entry.
        for stream_id in 1..=4 {
            streams.insert(stream_id, ());
            streams.insert(stream_id + 10_000, ());
            assert_eq!(
                poll_timeout(active_count.load(Ordering::Relaxed) != 0),
                Duration::from_millis(1)
            );
            streams.remove(&stream_id);
            assert_eq!(
                poll_timeout(active_count.load(Ordering::Relaxed) != 0),
                Duration::from_millis(1)
            );
            streams.remove(&(stream_id + 10_000));
            assert_eq!(
                poll_timeout(active_count.load(Ordering::Relaxed) != 0),
                Duration::from_millis(50)
            );
        }

        streams.insert(5, ());
        streams.insert(6, ());
        assert_eq!(
            poll_timeout(active_count.load(Ordering::Relaxed) != 0),
            Duration::from_millis(1)
        );
        streams.clear();
        assert_eq!(
            poll_timeout(active_count.load(Ordering::Relaxed) != 0),
            Duration::from_millis(50)
        );

        streams.insert(7, ());
        assert_eq!(
            poll_timeout(active_count.load(Ordering::Relaxed) != 0),
            Duration::from_millis(1)
        );
        drop(streams);
        assert_eq!(
            poll_timeout(active_count.load(Ordering::Relaxed) != 0),
            Duration::from_millis(50)
        );
    }

    struct NoopObserver;

    impl PacketWorkerObserver for NoopObserver {
        fn bind_worker_slot(&self, _worker_slot: usize) {}
        fn record_queue_drop(&self, _packet_bytes: usize) {}
        fn set_queue_bytes(&self, _queued_bytes: usize) {}
    }

    #[test]
    fn packet_buffer_drop_returns_its_allocation_to_the_bounded_pool() {
        let pool = Arc::new(PacketBufferPool::new(1));
        let buffer = pool.take().expect("take pooled buffer");
        assert!(pool.take().is_none());
        drop(buffer);

        assert_eq!(
            pool.buffers
                .lock()
                .expect("buffer pool lock")
                .last()
                .expect("recycled buffer")
                .len(),
            MAX_DATAGRAM_SIZE_BYTES,
        );
    }

    struct RouteRecordingWorker {
        route_id: Option<PacketRouteId>,
        group_idx: usize,
        received: mpsc::Sender<(PacketRouteId, SocketAddr, usize)>,
    }

    impl PacketWorker for RouteRecordingWorker {
        fn process_datagram(
            &mut self,
            peer: SocketAddr,
            _local_addr: SocketAddr,
            _packet: &mut [u8],
        ) {
            self.received
                .send((
                    self.route_id.expect("assigned route id"),
                    peer,
                    self.group_idx,
                ))
                .expect("record packet route");
        }

        fn poll(&mut self) {}
        fn poll_idle(&mut self) {}
        fn drain_with_active_polls(&mut self) {}
        fn drain_with_idle_polls(&mut self) {}

        fn set_packet_route_id(&mut self, route_id: PacketRouteId) {
            self.route_id = Some(route_id);
        }
    }

    #[cfg(all(
        unix,
        not(target_os = "solaris"),
        not(target_os = "illumos"),
        not(target_os = "cygwin")
    ))]
    #[test]
    fn reuseport_dispatch_routes_rebound_peer_across_groups_and_shards() {
        let bind = |address| {
            crate::bind_udp_socket(crate::UdpSocketConfig {
                bind_address: address,
                reuse_port: true,
                receive_buffer_bytes: 1024 * 1024,
                send_buffer_bytes: 1024 * 1024,
                read_timeout: Duration::from_millis(20),
            })
        };
        let first_socket = match bind("127.0.0.1:0".parse().expect("bind address")) {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind first reuseport socket: {error}"),
        };
        let local_addr = first_socket.local_addr().expect("listener address");
        let second_socket = bind(local_addr).expect("bind second reuseport socket");
        let client_a = UdpSocket::bind("127.0.0.1:0").expect("bind first client");
        let topology = RuntimeDataPlaneTopology {
            cpu_capacity: 4,
            listener_count: 0,
            pingora_listener_groups: 0,
            http3_listener_groups: 0,
            configured_worker_threads: 8,
            worker_threads_explicit: true,
            automatic_worker_budget: 8,
            worker_budget: 8,
            file_descriptor_worker_capacity: None,
            effective_worker_budget: 8,
            listener_workers: Vec::new(),
        };
        let (received_tx, received_rx) = mpsc::channel();
        let shutdown = ShutdownSignal::new();
        let spawn_group = |socket, worker_slot_base, group_idx| {
            spawn_packet_worker_group(
                &ListenerWorkerGroupConfig {
                    worker_count: 1,
                    shard_count: 2,
                    reuseport: true,
                    shard_queue_capacity: 16,
                    shard_queue_max_bytes: 4096,
                    pin_http3_workers: false,
                    worker_slot_base,
                },
                vec![socket],
                WorkerAffinity::from_topology(&topology, 8),
                {
                    let received = received_tx.clone();
                    move |_| {
                        Ok(RouteRecordingWorker {
                            route_id: None,
                            group_idx,
                            received: received.clone(),
                        })
                    }
                },
                Arc::new(NoopObserver),
                shutdown.clone(),
            )
        };
        let mut handles = spawn_group(first_socket, 0, 0).expect("spawn first reuseport group");
        handles
            .extend(spawn_group(second_socket, 4, 1).expect("spawn replacement reuseport group"));

        let mut initial = vec![0xc0, 0, 0, 0, 1, 8];
        initial.extend_from_slice(&[1, 2, 3, 4, 5, 6, 7, 8]);
        client_a
            .send_to(&initial, local_addr)
            .expect("send Initial packet");
        let (route_id, original_peer, original_group) = received_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("Initial packet reached a worker");

        let mut client_b = None;
        for probe_id in 0..64u8 {
            let candidate = UdpSocket::bind("127.0.0.1:0").expect("bind rebound client");
            let mut probe = vec![0xc0, 0, 0, 0, 1, 8];
            probe.extend_from_slice(&[2, 3, 4, 5, 6, 7, 8, probe_id]);
            candidate
                .send_to(&probe, local_addr)
                .expect("probe reuseport socket selection");
            let (_, _, group_idx) = received_rx
                .recv_timeout(Duration::from_secs(1))
                .expect("probe Initial packet reached a worker");
            if group_idx != original_group {
                client_b = Some(candidate);
                break;
            }
        }
        let client_b = client_b.expect("find a peer assigned to another reuseport group");

        let mut dcid = [0; 16];
        assert!(route_id.encode_into_cid(&mut dcid));
        let mut migrated = vec![0x40];
        migrated.extend_from_slice(&dcid);
        client_b
            .send_to(&migrated, local_addr)
            .expect("send packet after peer address change");
        let (migrated_route_id, migrated_peer, migrated_group) = received_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("migrated packet reached a worker");

        assert_eq!(migrated_route_id, route_id);
        assert_eq!(migrated_group, original_group);
        assert_ne!(migrated_peer, original_peer);

        let mut unknown_cid = [0; 16];
        assert!(PacketRouteId::next().encode_into_cid(&mut unknown_cid));
        let mut unknown_route = vec![0x40];
        unknown_route.extend_from_slice(&unknown_cid);
        client_b
            .send_to(&unknown_route, local_addr)
            .expect("send packet with unknown route ID");
        let (_, fallback_peer, _) = received_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("unknown route packet falls back to peer hashing");
        assert_eq!(
            fallback_peer,
            client_b.local_addr().expect("client address")
        );

        shutdown.store(true, Ordering::Relaxed);
        for handle in handles {
            handle
                .join()
                .expect("worker thread")
                .expect("worker result");
        }
    }

    struct WakeResponseWorker {
        socket: UdpSocket,
        signal: Option<ShardWakeSignal>,
        peer: Option<SocketAddr>,
        response_ready: Arc<AtomicBool>,
        backend_completed: mpsc::Sender<Instant>,
    }

    impl PacketWorker for WakeResponseWorker {
        fn process_datagram(
            &mut self,
            peer: SocketAddr,
            _local_addr: SocketAddr,
            _packet: &mut [u8],
        ) {
            self.peer = Some(peer);
            let ready = Arc::clone(&self.response_ready);
            let signal = self.signal.clone().expect("worker wake signal");
            let completed = self.backend_completed.clone();
            thread::spawn(move || {
                thread::sleep(Duration::from_millis(11));
                let completed_at = Instant::now();
                ready.store(true, Ordering::Release);
                let _ = completed.send(completed_at);
                signal.wake();
            });
        }

        fn poll(&mut self) {
            let mut packet = [0; 32];
            if let Ok((length, peer)) = self.socket.recv_from(&mut packet) {
                let local_addr = self.socket.local_addr().expect("local address");
                self.process_datagram(peer, local_addr, &mut packet[..length]);
            }
        }

        fn poll_idle(&mut self) {
            if self.response_ready.swap(false, Ordering::AcqRel)
                && let Some(peer) = self.peer.take()
            {
                self.socket
                    .send_to(b"response", peer)
                    .expect("send completed response");
            }
        }

        fn drain_with_active_polls(&mut self) {}
        fn drain_with_idle_polls(&mut self) {}

        fn set_shard_wake_signal(&mut self, signal: ShardWakeSignal) {
            self.signal = Some(signal);
        }

        fn has_in_flight_requests(&self) -> bool {
            self.peer.is_some()
        }
    }

    #[test]
    fn wake_signal_marks_its_owner_for_polling() {
        let signal = ShardWakeSignal::current();
        let initial_generation = signal.generation();
        signal.wake();

        assert_ne!(signal.generation(), initial_generation);
    }

    #[test]
    fn idle_poll_still_runs_when_the_timeout_expires() {
        let signal = ShardWakeSignal::current();
        let mut observed_generation = signal.generation();
        let deadline = std::time::Instant::now() + Duration::from_secs(1);
        let mut should_poll = false;

        while !should_poll && std::time::Instant::now() < deadline {
            should_poll = should_poll_idle(
                &signal,
                &mut observed_generation,
                deadline.saturating_duration_since(std::time::Instant::now()),
            );
        }

        assert!(should_poll, "idle timeout did not request a poll");
    }

    #[test]
    fn idle_poll_runs_immediately_for_a_ready_wake() {
        let signal = ShardWakeSignal::current();
        let mut observed_generation = signal.generation();
        signal.wake();

        assert!(should_poll_idle(
            &signal,
            &mut observed_generation,
            Duration::from_secs(1),
        ));
    }

    #[cfg(unix)]
    #[test]
    fn poll_wake_interrupts_a_wait() {
        let mut poll = Poll::new().expect("create poller");
        let mut events = Events::with_capacity(2);
        let signal = ShardWakeSignal::with_poll_waker(&poll).expect("create wake signal");
        let wake = signal.clone();
        let sender = std::thread::spawn(move || {
            std::thread::sleep(Duration::from_millis(5));
            wake.wake();
        });
        let started = Instant::now();

        poll.poll(&mut events, Some(Duration::from_secs(1)))
            .expect("poll socket and wake signal");

        assert!(events.iter().any(|event| event.token() == WAKE_TOKEN));
        assert!(started.elapsed() < Duration::from_millis(100));
        sender.join().expect("wake sender");
    }

    #[cfg(unix)]
    #[test]
    fn single_shard_wakes_response_without_another_datagram() {
        let listener = match UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind listener socket: {error}"),
        };
        let listener_addr = listener.local_addr().expect("listener address");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set client read timeout");
        let response_ready = Arc::new(AtomicBool::new(false));
        let (completed_tx, completed_rx) = mpsc::channel();
        let observer = Arc::new(NoopObserver);
        let topology = RuntimeDataPlaneTopology {
            cpu_capacity: 1,
            listener_count: 0,
            pingora_listener_groups: 0,
            http3_listener_groups: 0,
            configured_worker_threads: 1,
            worker_threads_explicit: true,
            automatic_worker_budget: 1,
            worker_budget: 1,
            file_descriptor_worker_capacity: None,
            effective_worker_budget: 1,
            listener_workers: Vec::new(),
        };
        let shutdown = ShutdownSignal::new();
        let runtime = WorkerThreadRuntime {
            worker_idx: 0,
            worker_slot_base: 0,
            pin_http3_workers: false,
            worker_affinity: WorkerAffinity::from_topology(&topology, 1),
            socket: listener,
            factory: Arc::new({
                let response_ready = Arc::clone(&response_ready);
                move |socket| {
                    Ok(WakeResponseWorker {
                        socket,
                        signal: None,
                        peer: None,
                        response_ready: Arc::clone(&response_ready),
                        backend_completed: completed_tx.clone(),
                    })
                }
            }),
            observer,
            shutdown: shutdown.clone(),
        };
        let worker = thread::spawn(move || run_single_packet_worker(runtime));
        client
            .send_to(b"request", listener_addr)
            .expect("send request datagram");
        let completed_at = completed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("backend completion");
        let mut response = [0; 32];
        let result = client.recv_from(&mut response);
        let response_delay = Instant::now().saturating_duration_since(completed_at);
        shutdown.store(true, Ordering::Relaxed);
        worker
            .join()
            .expect("worker thread")
            .expect("worker result");

        let (length, _) = result.expect("response datagram");
        assert_eq!(&response[..length], b"response");
        assert!(
            response_delay < Duration::from_millis(30),
            "response waited {response_delay:?} after backend completion"
        );
    }

    #[test]
    fn sharded_worker_wakes_response_on_backend_completion() {
        let listener = match UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind listener socket: {error}"),
        };
        listener
            .set_read_timeout(Some(Duration::from_millis(20)))
            .expect("set dispatcher read timeout");
        let listener_addr = listener.local_addr().expect("listener address");
        let client = UdpSocket::bind("127.0.0.1:0").expect("bind client socket");
        client
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set client read timeout");
        let response_ready = Arc::new(AtomicBool::new(false));
        let (completed_tx, completed_rx) = mpsc::channel();
        let observer = Arc::new(NoopObserver);
        let topology = RuntimeDataPlaneTopology {
            cpu_capacity: 2,
            listener_count: 0,
            pingora_listener_groups: 0,
            http3_listener_groups: 0,
            configured_worker_threads: 2,
            worker_threads_explicit: true,
            automatic_worker_budget: 2,
            worker_budget: 2,
            file_descriptor_worker_capacity: None,
            effective_worker_budget: 2,
            listener_workers: Vec::new(),
        };
        let shutdown = ShutdownSignal::new();
        let worker_handles = spawn_packet_worker_group(
            &ListenerWorkerGroupConfig {
                worker_count: 1,
                shard_count: 2,
                reuseport: false,
                shard_queue_capacity: 8,
                shard_queue_max_bytes: 4096,
                pin_http3_workers: false,
                worker_slot_base: 0,
            },
            vec![listener],
            WorkerAffinity::from_topology(&topology, 2),
            {
                let response_ready = Arc::clone(&response_ready);
                move |socket| {
                    Ok(WakeResponseWorker {
                        socket,
                        signal: None,
                        peer: None,
                        response_ready: Arc::clone(&response_ready),
                        backend_completed: completed_tx.clone(),
                    })
                }
            },
            observer,
            shutdown.clone(),
        )
        .expect("spawn routed packet workers");
        client
            .send_to(b"request", listener_addr)
            .expect("send request datagram");
        let completed_at = completed_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("backend completion");
        let mut response = [0; 32];
        let result = client.recv_from(&mut response);
        let response_delay = Instant::now().saturating_duration_since(completed_at);
        shutdown.store(true, Ordering::Relaxed);
        for worker in worker_handles {
            worker
                .join()
                .expect("worker thread")
                .expect("worker result");
        }

        let (length, _) = result.expect("response datagram");
        assert_eq!(&response[..length], b"response");
        assert!(
            response_delay < Duration::from_millis(8),
            "response waited {response_delay:?} after backend completion"
        );
    }
}
