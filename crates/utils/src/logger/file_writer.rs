use std::{
    io::{self, Write},
    sync::{
        Arc, OnceLock,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::{self, JoinHandle},
};

pub(super) const FILE_LOG_QUEUE_CAPACITY: usize = 1_024;
const MAX_FILE_LOG_MESSAGE_BYTES: usize = 64 * 1024;
static FILE_LOG_STATS: OnceLock<Arc<FileLogCounters>> = OnceLock::new();

#[derive(Default)]
pub(super) struct FileLogCounters {
    dropped_messages: AtomicU64,
    write_failures: AtomicU64,
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct FileLogStats {
    pub dropped_messages: u64,
    pub write_failures: u64,
}

/// Process-wide counters for application file logging, independent of the logger.
pub fn file_log_stats() -> FileLogStats {
    let stats = counters();
    FileLogStats {
        dropped_messages: stats.dropped_messages.load(Ordering::Relaxed),
        write_failures: stats.write_failures.load(Ordering::Relaxed),
    }
}

pub(super) fn counters() -> Arc<FileLogCounters> {
    Arc::clone(FILE_LOG_STATS.get_or_init(|| Arc::new(FileLogCounters::default())))
}

pub(super) struct AsyncFileWriter {
    sender: SyncSender<Vec<u8>>,
    stats: Arc<FileLogCounters>,
}

impl AsyncFileWriter {
    pub(super) fn spawn<W: Write + Send + 'static>(
        mut sink: W,
        capacity: usize,
        stats: Arc<FileLogCounters>,
    ) -> io::Result<(Self, JoinHandle<()>)> {
        let (sender, receiver) = mpsc::sync_channel::<Vec<u8>>(capacity);
        let worker_stats = Arc::clone(&stats);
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
                }
                if sink.flush().is_err() {
                    worker_stats.write_failures.fetch_add(1, Ordering::Relaxed);
                }
            })?;
        Ok((Self { sender, stats }, worker))
    }
}

impl Write for AsyncFileWriter {
    fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
        if bytes.is_empty() {
            return Ok(0);
        }
        // Bound both queue length and individual allocations under hostile input.
        if bytes.len() > MAX_FILE_LOG_MESSAGE_BYTES {
            self.stats.dropped_messages.fetch_add(1, Ordering::Relaxed);
        } else if let Err(TrySendError::Full(_) | TrySendError::Disconnected(_)) =
            self.sender.try_send(bytes.to_vec())
        {
            self.stats.dropped_messages.fetch_add(1, Ordering::Relaxed);
        }
        // Drops are observed through counters, never logged back into this sink.
        Ok(bytes.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        // The worker flushes after channel closure; lifecycle draining is separate.
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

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
            sender,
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
}
