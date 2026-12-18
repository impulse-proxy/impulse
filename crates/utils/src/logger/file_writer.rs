use std::{
    io::{self, Write},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc::{self, Receiver, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};

pub(super) const FILE_LOG_QUEUE_CAPACITY: usize = 1_024;
const MAX_FILE_LOG_MESSAGE_BYTES: usize = 64 * 1024;
const FILE_LOG_FLUSH_TIMEOUT: Duration = Duration::from_secs(2);
static FILE_LOG_CONTROLS: OnceLock<Mutex<Vec<Arc<FileLogControl>>>> = OnceLock::new();
static FILE_LOG_STATS: OnceLock<Arc<FileLogCounters>> = OnceLock::new();
static FILE_AUDIT_LOG_STATS: OnceLock<Arc<FileLogCounters>> = OnceLock::new();

#[derive(Default)]
pub(super) struct FileLogCounters {
    dropped_messages: AtomicU64,
    write_failures: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileLogStats {
    pub dropped_messages: u64,
    pub write_failures: u64,
    pub audit_dropped_messages: u64,
    pub audit_write_failures: u64,
}

/// Process-wide counters for application and audit file logging, independent of the logger.
pub fn file_log_stats() -> FileLogStats {
    let stats = counters();
    let audit_stats = audit_counters();
    FileLogStats {
        dropped_messages: stats.dropped_messages.load(Ordering::Relaxed),
        write_failures: stats.write_failures.load(Ordering::Relaxed),
        audit_dropped_messages: audit_stats.dropped_messages.load(Ordering::Relaxed),
        audit_write_failures: audit_stats.write_failures.load(Ordering::Relaxed),
    }
}

pub(super) fn counters() -> Arc<FileLogCounters> {
    Arc::clone(FILE_LOG_STATS.get_or_init(|| Arc::new(FileLogCounters::default())))
}

pub(super) fn audit_counters() -> Arc<FileLogCounters> {
    Arc::clone(FILE_AUDIT_LOG_STATS.get_or_init(|| Arc::new(FileLogCounters::default())))
}

pub(super) fn record_dropped_audit_message() {
    audit_counters()
        .dropped_messages
        .fetch_add(1, Ordering::Relaxed);
}

/// Close application and audit file logging and wait at most `timeout` for queued writes.
/// Returns false if the writer stalls, panics, or a concurrent operation holds a control lock.
/// Write failures remain visible in `file_log_stats`, even when draining completes.
pub fn shutdown_file_logger(timeout: Duration) -> bool {
    let Some(controls) = FILE_LOG_CONTROLS.get() else {
        return true;
    };
    let Ok(controls) = controls.try_lock() else {
        return false;
    };
    let started = Instant::now();
    controls
        .iter()
        .all(|control| control.shutdown(timeout.saturating_sub(started.elapsed())))
}

pub(super) fn install_file_log_control(control: Arc<FileLogControl>) {
    let controls = FILE_LOG_CONTROLS.get_or_init(|| Mutex::new(Vec::new()));
    controls
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
        .push(control);
}

pub(super) struct FileLogControl {
    sender: Mutex<Option<SyncSender<Vec<u8>>>>,
    completion: Mutex<Receiver<()>>,
    completed: Arc<AtomicBool>,
    enqueued_messages: AtomicU64,
    written_messages: Arc<AtomicU64>,
}

impl FileLogControl {
    fn shutdown(&self, timeout: Duration) -> bool {
        let started = Instant::now();
        let Ok(mut sender) = self.sender.try_lock() else {
            return false;
        };
        sender.take();
        drop(sender);
        if self.completed.load(Ordering::Acquire) {
            return true;
        }
        let Ok(completion) = self.completion.try_lock() else {
            return false;
        };
        completion
            .recv_timeout(timeout.saturating_sub(started.elapsed()))
            .is_ok()
            || self.completed.load(Ordering::Acquire)
    }
}

pub(super) struct AsyncFileWriter {
    control: Arc<FileLogControl>,
    stats: Arc<FileLogCounters>,
}

impl AsyncFileWriter {
    pub(super) fn control(&self) -> Arc<FileLogControl> {
        Arc::clone(&self.control)
    }

    pub(super) fn spawn<W: Write + Send + 'static>(
        mut sink: W,
        capacity: usize,
        stats: Arc<FileLogCounters>,
    ) -> io::Result<(Self, JoinHandle<()>)> {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(capacity);
        let (done_tx, done_rx) = mpsc::channel();
        let completed = Arc::new(AtomicBool::new(false));
        let worker_completed = Arc::clone(&completed);
        let worker_stats = Arc::clone(&stats);
        let written_messages = Arc::new(AtomicU64::new(0));
        let worker_written_messages = Arc::clone(&written_messages);
        let worker = thread::Builder::new()
            .name("impulse-log-writer".to_string())
            .spawn(move || {
                for message in receiver {
                    if sink.write_all(&message).is_err() {
                        worker_stats.write_failures.fetch_add(1, Ordering::Relaxed);
                        worker_stats
                            .dropped_messages
                            .fetch_add(1, Ordering::Relaxed);
                    }
                    worker_written_messages.fetch_add(1, Ordering::Release);
                }
                if sink.flush().is_err() {
                    worker_stats.write_failures.fetch_add(1, Ordering::Relaxed);
                }
                worker_completed.store(true, Ordering::Release);
                let _ = done_tx.send(());
            })?;
        let control = Arc::new(FileLogControl {
            sender: Mutex::new(Some(sender)),
            completion: Mutex::new(done_rx),
            completed,
            enqueued_messages: AtomicU64::new(0),
            written_messages,
        });
        Ok((Self { control, stats }, worker))
    }
}

impl Write for AsyncFileWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        // Bound both queue length and individual allocations under hostile input.
        let dropped = if bytes.len() > MAX_FILE_LOG_MESSAGE_BYTES {
            true
        } else {
            let message = bytes.to_vec();
            match self.control.sender.try_lock() {
                Ok(sender) => match sender.as_ref() {
                    Some(sender) => match sender.try_send(message) {
                        Ok(()) => {
                            self.control
                                .enqueued_messages
                                .fetch_add(1, Ordering::Release);
                            false
                        }
                        Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) => true,
                    },
                    None => true,
                },
                Err(_) => true,
            }
        };
        if dropped {
            self.stats.dropped_messages.fetch_add(1, Ordering::Relaxed);
        }
        // Drops are observed through counters, never logged back into this sink.
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        let target = match self.control.sender.lock() {
            Ok(_) => self.control.enqueued_messages.load(Ordering::Acquire),
            Err(_) => return Ok(()),
        };
        let deadline = Instant::now() + FILE_LOG_FLUSH_TIMEOUT;
        while self.control.written_messages.load(Ordering::Acquire) < target
            && !self.control.completed.load(Ordering::Acquire)
            && Instant::now() < deadline
        {
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct BlockedWriter {
        started: Option<mpsc::Sender<()>>,
        release: mpsc::Receiver<()>,
        output: Arc<Mutex<Vec<u8>>>,
    }

    impl Write for BlockedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(started) = self.started.take() {
                started.send(()).expect("started");
                self.release.recv().expect("release");
            }
            self.output.lock().expect("output").extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn saturated_queue_drops_without_waiting_for_the_writer() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let output = Arc::new(Mutex::new(Vec::new()));
        let stats = Arc::new(FileLogCounters::default());
        let sink = BlockedWriter {
            started: Some(started_tx),
            release: release_rx,
            output: Arc::clone(&output),
        };
        let (mut writer, worker) =
            AsyncFileWriter::spawn(sink, 1, Arc::clone(&stats)).expect("worker");
        writer.write_all(b"first\n").expect("enqueue first");
        started_rx
            .recv_timeout(std::time::Duration::from_secs(5))
            .expect("worker started");
        writer.write_all(b"second\n").expect("enqueue second");
        writer.write_all(b"dropped\n").expect("nonblocking drop");
        let dropped = stats.dropped_messages.load(Ordering::Relaxed);
        release_tx.send(()).expect("release worker");
        drop(writer);
        worker.join().expect("worker exits");
        assert_eq!(dropped, 1);
        assert_eq!(stats.write_failures.load(Ordering::Relaxed), 0);
        assert_eq!(*output.lock().expect("output"), b"first\nsecond\n");
    }

    struct FailingWriter;
    impl Write for FailingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            Err(io::Error::other("disk full"))
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn write_errors_are_counted_without_recursive_logging() {
        let stats = Arc::new(FileLogCounters::default());
        let (mut writer, worker) =
            AsyncFileWriter::spawn(FailingWriter, 2, Arc::clone(&stats)).expect("worker");
        writer.write_all(b"first\n").expect("enqueue");
        writer.write_all(b"second\n").expect("enqueue");
        drop(writer);
        worker.join().expect("worker exits");
        assert_eq!(stats.write_failures.load(Ordering::Relaxed), 2);
        assert_eq!(stats.dropped_messages.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn oversized_messages_and_disconnected_workers_are_counted_as_drops() {
        let (sender, receiver) = mpsc::sync_channel(1);
        let stats = Arc::new(FileLogCounters::default());
        let mut writer = AsyncFileWriter {
            control: Arc::new(FileLogControl {
                sender: Mutex::new(Some(sender)),
                completion: Mutex::new(mpsc::channel().1),
                completed: Arc::new(AtomicBool::new(false)),
                enqueued_messages: AtomicU64::new(0),
                written_messages: Arc::new(AtomicU64::new(0)),
            }),
            stats: Arc::clone(&stats),
        };
        writer
            .write_all(&vec![b'x'; MAX_FILE_LOG_MESSAGE_BYTES + 1])
            .expect("oversized drop");
        assert!(matches!(
            receiver.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        drop(receiver);
        writer
            .write_all(b"disconnected\n")
            .expect("disconnected drop");
        assert_eq!(stats.dropped_messages.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn shutdown_drains_and_flushes_while_logger_still_owns_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("application.log");
        let sink = io::BufWriter::new(std::fs::File::create(&path).expect("file"));
        let stats = Arc::new(FileLogCounters::default());
        let (mut writer, worker) =
            AsyncFileWriter::spawn(sink, 2, Arc::clone(&stats)).expect("worker");
        writer.write_all(b"first\n").expect("first");
        writer.write_all(b"final shutdown record\n").expect("final");
        let control = writer.control();
        assert!(control.shutdown(Duration::from_secs(2)));
        assert_eq!(
            std::fs::read(&path).expect("flushed log"),
            b"first\nfinal shutdown record\n"
        );
        assert!(control.shutdown(Duration::ZERO));
        writer.write_all(b"after shutdown\n").expect("count drop");
        assert_eq!(stats.dropped_messages.load(Ordering::Relaxed), 1);
        worker.join().expect("worker");
    }

    #[test]
    fn shutdown_times_out_without_joining_a_blocked_writer() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let output = Arc::new(Mutex::new(Vec::new()));
        let sink = BlockedWriter {
            started: Some(started_tx),
            release: release_rx,
            output: Arc::clone(&output),
        };
        let (mut writer, worker) =
            AsyncFileWriter::spawn(sink, 1, Arc::new(FileLogCounters::default())).expect("worker");
        writer.write_all(b"blocked\n").expect("enqueue");
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("started");
        writer.write_all(b"queued\n").expect("enqueue");
        let control = writer.control();
        let started = Instant::now();
        let drained = control.shutdown(Duration::from_millis(10));
        let elapsed = started.elapsed();
        release_tx.send(()).expect("release");
        worker.join().expect("worker");
        assert!(!drained);
        assert!(elapsed < Duration::from_secs(1));
        assert!(control.shutdown(Duration::ZERO));
        assert_eq!(*output.lock().expect("output"), b"blocked\nqueued\n");
    }

    #[test]
    fn shutdown_completes_after_failed_writes() {
        let stats = Arc::new(FileLogCounters::default());
        let (mut writer, worker) =
            AsyncFileWriter::spawn(FailingWriter, 1, Arc::clone(&stats)).expect("worker");
        writer.write_all(b"failed\n").expect("enqueue");
        assert!(writer.control().shutdown(Duration::from_secs(2)));
        worker.join().expect("worker");
        assert_eq!(stats.write_failures.load(Ordering::Relaxed), 1);
        assert_eq!(stats.dropped_messages.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn shutdown_never_waits_on_a_busy_control_lock() {
        let (writer, worker) =
            AsyncFileWriter::spawn(io::sink(), 1, Arc::new(FileLogCounters::default()))
                .expect("worker");
        let control = writer.control();
        let guard = control.sender.lock().expect("sender");
        assert!(!control.shutdown(Duration::ZERO));
        drop(guard);
        assert!(control.shutdown(Duration::from_secs(2)));
        worker.join().expect("worker");
    }

    struct PanickingWriter;
    impl Write for PanickingWriter {
        fn write(&mut self, _: &[u8]) -> io::Result<usize> {
            panic!("writer failed");
        }
        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn shutdown_reports_a_panicked_worker_without_hanging() {
        let (mut writer, worker) =
            AsyncFileWriter::spawn(PanickingWriter, 1, Arc::new(FileLogCounters::default()))
                .expect("worker");
        writer.write_all(b"panic\n").expect("enqueue");
        assert!(worker.join().is_err());
        assert!(!writer.control().shutdown(Duration::from_secs(2)));
    }
}
