#[cfg(target_os = "linux")]
use std::mem::MaybeUninit;
#[cfg(unix)]
use std::os::fd::AsRawFd;
use std::{
    net::{SocketAddr, UdpSocket},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread,
    time::{Duration, Instant},
};

use impulse_config::runtime::{WorkerAffinity, http3_execution_units_per_worker};
use log::error;
#[cfg(unix)]
use mio::{Events, Interest, Poll, Token, Waker, unix::SourceFd};
#[cfg(target_os = "linux")]
use socket2::SockRef;

const MAX_DATAGRAM_SIZE_BYTES: usize = 65_535;
const MAX_RETAINED_PACKET_BUFFER_BYTES: usize = 16 * 1024 * 1024;
const FNV_OFFSET_BASIS_64: u64 = 0xcbf2_9ce4_8422_2325;
const FNV_PRIME_64: u64 = 0x0000_0100_0000_01b3;
#[cfg(unix)]
const SOCKET_TOKEN: Token = Token(0);
#[cfg(unix)]
const WAKE_TOKEN: Token = Token(1);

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
    fn set_shard_wake_signal(&mut self, _signal: ShardWakeSignal) {}
    fn has_in_flight_requests(&self) -> bool {
        false
    }
}

pub trait PacketWorkerObserver: Send + Sync + 'static {
    fn bind_worker_slot(&self, worker_slot: usize);
    fn record_queue_drop(&self, packet_bytes: usize);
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
    bytes: PacketBytes,
}

enum PacketBytes {
    Pooled(PacketBuffer),
    Copied(Vec<u8>),
}

impl PacketBytes {
    fn len(&self) -> usize {
        match self {
            Self::Pooled(buffer) => buffer.len,
            Self::Copied(bytes) => bytes.len(),
        }
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        match self {
            Self::Pooled(buffer) => buffer.as_mut_slice(),
            Self::Copied(bytes) => bytes,
        }
    }

    fn into_pooled(self) -> Option<PacketBuffer> {
        match self {
            Self::Pooled(buffer) => Some(buffer),
            Self::Copied(_) => None,
        }
    }
}

struct PacketBuffer {
    storage: Vec<u8>,
    len: usize,
}

impl PacketBuffer {
    fn new() -> Self {
        Self {
            storage: Vec::new(),
            len: 0,
        }
    }

    fn ensure_capacity(&mut self, len: usize) {
        if self.storage.len() < len {
            self.storage.resize(len, 0);
        }
    }

    fn receive_slice(&mut self, len: usize) -> &mut [u8] {
        &mut self.storage[..len]
    }

    fn set_len(&mut self, len: usize) {
        debug_assert!(len <= self.storage.len());
        self.len = len;
    }

    fn as_mut_slice(&mut self) -> &mut [u8] {
        &mut self.storage[..self.len]
    }
}

#[cfg(target_os = "linux")]
fn peek_udp_datagram_length(socket: &UdpSocket) -> std::io::Result<usize> {
    let mut probe = [MaybeUninit::uninit()];
    SockRef::from(socket)
        .recv_from_with_flags(&mut probe, libc::MSG_PEEK | libc::MSG_TRUNC)
        .map(|(length, _)| length)
}

struct PacketBufferPool {
    available: Vec<PacketBuffer>,
    allocated: usize,
    capacity: usize,
    retained_bytes: usize,
}

impl PacketBufferPool {
    fn new(capacity: usize) -> Self {
        Self {
            available: Vec::with_capacity(capacity),
            allocated: 0,
            capacity,
            retained_bytes: 0,
        }
    }

    fn take(&mut self) -> Option<PacketBuffer> {
        if let Some(buffer) = self.available.pop() {
            self.retained_bytes -= buffer.storage.capacity();
            return Some(buffer);
        }
        if self.allocated == self.capacity {
            return None;
        }
        self.allocated += 1;
        Some(PacketBuffer::new())
    }

    fn put(&mut self, buffer: PacketBuffer) {
        debug_assert!(self.available.len() < self.allocated);
        let buffer_bytes = buffer.storage.capacity();
        if self.retained_bytes.saturating_add(buffer_bytes) > MAX_RETAINED_PACKET_BUFFER_BYTES {
            self.allocated -= 1;
            return;
        }
        self.retained_bytes += buffer_bytes;
        self.available.push(buffer);
    }

    fn collect_returns(&mut self, returns: &[Receiver<PacketBuffer>]) {
        for receiver in returns {
            while let Ok(buffer) = receiver.try_recv() {
                self.put(buffer);
            }
        }
    }
}

enum QueueSendError {
    ByteLimit,
    Full(IngressPacket),
    Disconnected(IngressPacket),
}

fn try_queue_packet(
    sender: &SyncSender<IngressPacket>,
    queued_bytes: &AtomicUsize,
    max_queued_bytes: usize,
    packet_bytes: usize,
    make_packet: impl FnOnce() -> IngressPacket,
) -> Result<(), QueueSendError> {
    if !try_reserve_shard_queue_bytes(queued_bytes, packet_bytes, max_queued_bytes) {
        return Err(QueueSendError::ByteLimit);
    }

    match sender.try_send(make_packet()) {
        Ok(()) => Ok(()),
        Err(TrySendError::Full(packet)) => {
            release_shard_queue_bytes(queued_bytes, packet_bytes);
            Err(QueueSendError::Full(packet))
        }
        Err(TrySendError::Disconnected(packet)) => {
            release_shard_queue_bytes(queued_bytes, packet_bytes);
            Err(QueueSendError::Disconnected(packet))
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

struct ShardedWorkerConfig {
    shard_count: usize,
    shard_queue_capacity: usize,
    shard_queue_max_bytes: usize,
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
    let factory = Arc::new(factory);
    let mut worker_handles = Vec::with_capacity(sockets.len());
    let shard_count = config.shard_count.max(1);
    let execution_units_per_worker = http3_execution_units_per_worker(shard_count);
    for (socket_idx, socket) in sockets.into_iter().enumerate() {
        let worker_slot_base = config
            .worker_slot_base
            .saturating_add(socket_idx.saturating_mul(execution_units_per_worker));
        let worker_idx = worker_slot_base / execution_units_per_worker;
        let thread_name = if shard_count > 1 {
            format!("impulse-data-plane-{worker_idx}-dispatcher")
        } else {
            format!("impulse-data-plane-{worker_idx}")
        };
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
        let sharded_config = ShardedWorkerConfig {
            shard_count: config.shard_count,
            shard_queue_capacity: config.shard_queue_capacity,
            shard_queue_max_bytes: config.shard_queue_max_bytes,
        };
        let handle = thread::Builder::new()
            .name(thread_name)
            .spawn(move || {
                if sharded_config.shard_count <= 1 {
                    run_single_packet_worker(worker_runtime)
                } else {
                    run_sharded_packet_worker(worker_runtime, sharded_config)
                }
            })
            .map_err(|error| format!("failed to spawn worker {worker_idx}: {error}"))?;
        worker_handles.push(handle);
    }
    Ok(worker_handles)
}

fn run_sharded_packet_worker<F, W, O>(
    runtime: WorkerThreadRuntime<F, O>,
    config: ShardedWorkerConfig,
) -> Result<(), String>
where
    F: Fn(UdpSocket) -> Result<W, String> + Send + Sync + 'static,
    W: PacketWorker,
    O: PacketWorkerObserver,
{
    maybe_pin_worker(
        runtime.worker_slot_base,
        runtime.pin_http3_workers,
        &runtime.worker_affinity,
    );
    runtime.observer.bind_worker_slot(runtime.worker_slot_base);
    let local_addr = runtime
        .socket
        .local_addr()
        .map_err(|error| format!("worker {} local_addr failed: {error}", runtime.worker_idx))?;

    let mut shard_handles = Vec::with_capacity(config.shard_count);
    let mut shard_senders: Vec<SyncSender<IngressPacket>> = Vec::with_capacity(config.shard_count);
    let mut shard_queue_bytes = Vec::with_capacity(config.shard_count);
    let mut packet_buffer_returns = Vec::with_capacity(config.shard_count);

    for shard_idx in 0..config.shard_count {
        let shard_socket = runtime.socket.try_clone().map_err(|error| {
            format!(
                "worker {} shard {} socket clone failed: {error}",
                runtime.worker_idx, shard_idx
            )
        })?;
        let factory = Arc::clone(&runtime.factory);
        let observer = Arc::clone(&runtime.observer);
        let shutdown = runtime.shutdown.clone();
        let worker_slot = runtime
            .worker_slot_base
            .saturating_add(1)
            .saturating_add(shard_idx);
        let queue_bytes = Arc::new(AtomicUsize::new(0));
        shard_queue_bytes.push(Arc::clone(&queue_bytes));
        let (sender, receiver) = mpsc::sync_channel(config.shard_queue_capacity);
        shard_senders.push(sender);
        let (buffer_return_sender, buffer_return_receiver) =
            mpsc::sync_channel(config.shard_queue_capacity.saturating_add(1));
        packet_buffer_returns.push(buffer_return_receiver);
        let worker_idx = runtime.worker_idx;
        let pin_http3_workers = runtime.pin_http3_workers;
        let worker_affinity = runtime.worker_affinity.clone();

        let handle = thread::Builder::new()
            .name(format!("impulse-data-plane-{worker_idx}-shard-{shard_idx}"))
            .spawn(move || -> Result<(), String> {
                maybe_pin_worker(worker_slot, pin_http3_workers, &worker_affinity);
                observer.bind_worker_slot(worker_slot);
                let wake_signal = ShardWakeSignal::current();
                let mut worker = factory(shard_socket).map_err(|error| {
                    format!("worker {worker_idx} shard {shard_idx} init failed: {error}")
                })?;
                worker.set_shard_wake_signal(wake_signal.clone());
                let idle_timeout = Duration::from_millis(10);
                let mut observed_wake_generation = wake_signal.generation();
                while !shutdown.load(Ordering::Relaxed) {
                    match receiver.try_recv() {
                        Ok(packet) => {
                            let packet_bytes = packet.bytes.len();
                            let IngressPacket {
                                peer,
                                local_addr,
                                mut bytes,
                            } = packet;
                            worker.process_datagram(peer, local_addr, bytes.as_mut_slice());
                            release_shard_queue_bytes(queue_bytes.as_ref(), packet_bytes);
                            if let Some(buffer) = bytes.into_pooled() {
                                let _ = buffer_return_sender.try_send(buffer);
                            }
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
                format!("failed to spawn worker {worker_idx} shard {shard_idx}: {error}")
            })?;
        shard_handles.push(handle);
    }

    let mut receive_buffer = [0; MAX_DATAGRAM_SIZE_BYTES];
    let packet_buffer_capacity = config
        .shard_count
        .max(1)
        .saturating_mul(config.shard_queue_capacity.saturating_add(2))
        .saturating_add(1);
    let mut packet_buffers = PacketBufferPool::new(packet_buffer_capacity);
    while !runtime.shutdown.load(Ordering::Relaxed) {
        packet_buffers.collect_returns(&packet_buffer_returns);
        let mut packet_buffer = packet_buffers.take();
        let received = (|| {
            #[cfg(target_os = "linux")]
            {
                let length = peek_udp_datagram_length(&runtime.socket)?;
                if length > MAX_DATAGRAM_SIZE_BYTES {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::InvalidData,
                        "UDP datagram exceeds maximum size",
                    ));
                }
                if let Some(buffer) = packet_buffer.as_mut() {
                    buffer.ensure_capacity(length);
                    runtime.socket.recv_from(buffer.receive_slice(length))
                } else {
                    runtime.socket.recv_from(&mut receive_buffer[..length])
                }
            }
            #[cfg(not(target_os = "linux"))]
            {
                if let Some(buffer) = packet_buffer.as_mut() {
                    buffer.ensure_capacity(MAX_DATAGRAM_SIZE_BYTES);
                    runtime
                        .socket
                        .recv_from(buffer.receive_slice(MAX_DATAGRAM_SIZE_BYTES))
                } else {
                    runtime.socket.recv_from(&mut receive_buffer)
                }
            }
        })();
        match received {
            Ok((0, _)) => {
                if let Some(buffer) = packet_buffer {
                    packet_buffers.put(buffer);
                }
            }
            Ok((length, peer)) => {
                let shard_idx = shard_index_for_peer(&peer, config.shard_count);
                if let Some(buffer) = packet_buffer.as_mut() {
                    buffer.set_len(length);
                }
                match try_queue_packet(
                    &shard_senders[shard_idx],
                    shard_queue_bytes[shard_idx].as_ref(),
                    config.shard_queue_max_bytes,
                    length,
                    || IngressPacket {
                        peer,
                        local_addr,
                        bytes: match packet_buffer.take() {
                            Some(buffer) => PacketBytes::Pooled(buffer),
                            None => PacketBytes::Copied(receive_buffer[..length].to_vec()),
                        },
                    },
                ) {
                    Ok(()) => {
                        shard_handles[shard_idx].thread().unpark();
                        runtime
                            .observer
                            .set_queue_bytes(total_queue_bytes(&shard_queue_bytes));
                    }
                    Err(QueueSendError::ByteLimit) => {
                        if let Some(buffer) = packet_buffer {
                            packet_buffers.put(buffer);
                        }
                        runtime.observer.record_queue_drop(length);
                        runtime
                            .observer
                            .set_queue_bytes(total_queue_bytes(&shard_queue_bytes));
                    }
                    Err(QueueSendError::Full(packet)) => {
                        runtime.observer.record_queue_drop(packet.bytes.len());
                        if let Some(buffer) = packet.bytes.into_pooled() {
                            packet_buffers.put(buffer);
                        }
                        runtime
                            .observer
                            .set_queue_bytes(total_queue_bytes(&shard_queue_bytes));
                    }
                    Err(QueueSendError::Disconnected(_packet)) => {
                        return Err(format!(
                            "worker {} shard {} dispatch channel disconnected",
                            runtime.worker_idx, shard_idx
                        ));
                    }
                }
            }
            Err(error)
                if matches!(
                    error.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) =>
            {
                if let Some(buffer) = packet_buffer {
                    packet_buffers.put(buffer);
                }
            }
            Err(error) => {
                if let Some(buffer) = packet_buffer {
                    packet_buffers.put(buffer);
                }
                return Err(format!(
                    "worker {} ingress recv failed: {error}",
                    runtime.worker_idx
                ));
            }
        }
    }
    drop(shard_senders);

    let mut shard_failed = false;
    for handle in shard_handles {
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(error)) => {
                shard_failed = true;
                error!(
                    "Worker {} shard exited with error: {error}",
                    runtime.worker_idx
                );
            }
            Err(_) => {
                shard_failed = true;
                error!("Worker {} shard thread panicked", runtime.worker_idx);
            }
        }
    }
    if shard_failed {
        Err(format!(
            "worker {} had failing shard(s)",
            runtime.worker_idx
        ))
    } else {
        Ok(())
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
        worker.set_shard_wake_signal(wake_signal);
        while !runtime.shutdown.load(Ordering::Relaxed) {
            let timeout = if worker.has_in_flight_requests() {
                Duration::from_millis(1)
            } else {
                Duration::from_millis(50)
            };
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
        worker.set_shard_wake_signal(ShardWakeSignal::current());
        while !runtime.shutdown.load(Ordering::Relaxed) {
            worker.poll();
        }
        worker
    };
    worker.drain_with_active_polls();
    Ok(())
}

fn total_queue_bytes(counters: &[Arc<AtomicUsize>]) -> usize {
    counters
        .iter()
        .map(|counter| counter.load(Ordering::Relaxed))
        .sum()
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
    use super::*;
    use impulse_config::runtime::RuntimeDataPlaneTopology;

    struct NoopObserver;

    impl PacketWorkerObserver for NoopObserver {
        fn bind_worker_slot(&self, _worker_slot: usize) {}
        fn record_queue_drop(&self, _packet_bytes: usize) {}
        fn set_queue_bytes(&self, _queued_bytes: usize) {}
    }

    fn test_packet(bytes: &[u8]) -> IngressPacket {
        IngressPacket {
            peer: "127.0.0.1:12345".parse().expect("peer address"),
            local_addr: "127.0.0.1:443".parse().expect("local address"),
            bytes: PacketBytes::Copied(bytes.to_vec()),
        }
    }

    #[test]
    fn packet_buffer_pool_reuses_owned_buffers_within_its_cap() {
        let mut pool = PacketBufferPool::new(1);
        let first = pool.take().expect("first pooled buffer");
        let mut first = first;
        first.ensure_capacity(64);
        let address = first.storage.as_ptr();
        pool.put(first);

        let reused = pool.take().expect("reused pooled buffer");
        assert_eq!(reused.storage.as_ptr(), address);
        assert!(pool.take().is_none(), "pool exceeded its configured cap");
    }

    #[test]
    fn owned_packet_buffer_receives_initialized_datagram_bytes() {
        let receiver = match UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind receiver: {error}"),
        };
        receiver
            .set_read_timeout(Some(Duration::from_secs(1)))
            .expect("set receiver timeout");
        let sender = match UdpSocket::bind("127.0.0.1:0") {
            Ok(socket) => socket,
            Err(error) if error.kind() == std::io::ErrorKind::PermissionDenied => return,
            Err(error) => panic!("bind sender: {error}"),
        };
        let payload = b"owned UDP packet";
        sender
            .send_to(payload, receiver.local_addr().expect("receiver address"))
            .expect("send datagram");
        #[cfg(target_os = "linux")]
        assert_eq!(
            peek_udp_datagram_length(&receiver).expect("peek datagram length"),
            payload.len()
        );

        let mut buffer = PacketBuffer::new();
        buffer.ensure_capacity(payload.len());
        let (length, peer) = receiver
            .recv_from(buffer.receive_slice(payload.len()))
            .expect("receive into owned buffer");
        buffer.set_len(length);

        assert_eq!(peer, sender.local_addr().expect("sender address"));
        assert_eq!(buffer.as_mut_slice(), payload);
    }

    #[test]
    fn full_packet_queue_drops_without_leaking_queue_byte_reservation() {
        let queued_bytes = AtomicUsize::new(0);
        let (sender, receiver) = mpsc::sync_channel(1);
        assert!(try_queue_packet(&sender, &queued_bytes, 16, 5, || test_packet(b"first")).is_ok());
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 5);

        let Err(QueueSendError::Full(dropped)) =
            try_queue_packet(&sender, &queued_bytes, 16, 4, || test_packet(b"drop"))
        else {
            panic!("full channel should drop packet");
        };
        assert_eq!(dropped.bytes.len(), 4);
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 5);

        let processed = receiver.try_recv().expect("queued packet");
        release_shard_queue_bytes(&queued_bytes, processed.bytes.len());
        assert_eq!(queued_bytes.load(Ordering::Relaxed), 0);
    }

    #[test]
    fn packet_byte_limit_drops_without_reserving_more_bytes() {
        let queued_bytes = AtomicUsize::new(6);
        let (sender, _receiver) = mpsc::sync_channel(1);

        let Err(QueueSendError::ByteLimit) =
            try_queue_packet(&sender, &queued_bytes, 8, 7, || test_packet(b"too big"))
        else {
            panic!("packet over byte cap should be dropped");
        };

        assert_eq!(queued_bytes.load(Ordering::Relaxed), 6);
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
        let runtime = WorkerThreadRuntime {
            worker_idx: 0,
            worker_slot_base: 0,
            pin_http3_workers: false,
            worker_affinity: WorkerAffinity::from_topology(&topology, 2),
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
        let worker = thread::spawn(move || {
            run_sharded_packet_worker(
                runtime,
                ShardedWorkerConfig {
                    shard_count: 2,
                    shard_queue_capacity: 8,
                    shard_queue_max_bytes: 4096,
                },
            )
        });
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
            response_delay < Duration::from_millis(8),
            "response waited {response_delay:?} after backend completion"
        );
    }
}
