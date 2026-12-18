#[cfg(unix)]
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::{
    fs::{File, OpenOptions, create_dir_all},
    io::Write,
    path::Path,
    sync::{
        Mutex, OnceLock,
        atomic::{AtomicBool, Ordering},
    },
};

use env_logger::{Builder, Target};
use log::LevelFilter;

use crate::logger::{
    errors::{build_create_log_dir_error, build_open_log_file_error},
    file_writer::{
        AsyncFileWriter, FILE_LOG_QUEUE_CAPACITY, FileLogControl, audit_counters, counters,
        install_file_log_control, record_dropped_audit_message,
    },
    formatter::{build_json_payload, sanitize_log_text, should_passthrough_raw_json_target},
};

static LOGGER_INIT_MUTEX: OnceLock<Mutex<()>> = OnceLock::new();
static LOGGER_INITIALIZED: AtomicBool = AtomicBool::new(false);

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum LoggerInitStatus {
    Initialized,
    AlreadyInitialized,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LogLevelError {
    level: String,
}

impl LogLevelError {
    fn new(level: &str) -> Self {
        Self {
            level: level.to_string(),
        }
    }
}

impl std::fmt::Display for LogLevelError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "invalid log level '{}'", self.level)
    }
}

impl std::error::Error for LogLevelError {}

pub fn init_logger(log_level: &str, log_enabled: bool, log_file: &str, json: bool) {
    let _ = try_init_logger(log_level, log_enabled, log_file, json);
}

pub fn try_init_logger(
    log_level: &str,
    log_enabled: bool,
    log_file: &str,
    json: bool,
) -> LoggerInitStatus {
    let mutex = LOGGER_INIT_MUTEX.get_or_init(|| Mutex::new(()));
    let _guard = mutex
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner());

    if LOGGER_INITIALIZED.load(Ordering::Acquire) {
        return LoggerInitStatus::AlreadyInitialized;
    }

    let status = configure_and_init_logger(log_level, log_enabled, log_file, json);
    LOGGER_INITIALIZED.store(true, Ordering::Release);
    status
}

fn configure_and_init_logger(
    log_level: &str,
    log_enabled: bool,
    log_file: &str,
    json: bool,
) -> LoggerInitStatus {
    let level = parse_log_level_filter(log_level).unwrap_or_else(|_| {
        eprintln!(
            "Invalid log level '{}', defaulting to 'impulse' (info)",
            log_level
        );
        LevelFilter::Info
    });

    let mut audit_writer = None;
    let mut file_control = None;
    let mut builder = Builder::new();
    // Keep env_logger's internal filter fully open and use log::set_max_level
    // as the single effective runtime gate so live level raises work too.
    builder.filter_level(LevelFilter::Trace);

    builder.format(move |buf, record| {
        if should_passthrough_raw_json_target(record.target()) {
            return writeln!(buf, "{}", record.args());
        }

        let message = sanitize_log_text(&record.args().to_string());

        if json {
            let payload = build_json_payload(
                &buf.timestamp_seconds().to_string(),
                &record.level().as_str().to_ascii_lowercase(),
                record.target(),
                &message,
            );

            writeln!(buf, "{payload}")
        } else {
            writeln!(
                buf,
                "{} {} [{}] {}",
                buf.timestamp_seconds(),
                record.level(),
                record.target(),
                message
            )
        }
    });

    // only write to file if enabled
    if log_enabled {
        if let Some(parent) = Path::new(log_file).parent()
            && let Err(err) = create_dir_all(parent)
        {
            eprintln!("{}", build_create_log_dir_error(log_file, parent, &err));
            return try_init_builder(builder, level, None, None);
        }

        // Restrict newly-created log files (0o640, not world-readable) and
        // refuse to follow a symlinked path — the log is opened as root before
        // privilege drop, so a symlink there would be a root-write primitive.
        let file = match open_log_file(log_file) {
            Ok(file) => file,
            Err(err) => {
                eprintln!("{}", build_open_log_file_error(log_file, &err));
                return try_init_builder(builder, level, None, None);
            }
        };

        // Audit records use an independent bounded writer so request handling
        // never waits for filesystem I/O or application-log queue capacity.
        let audit = match file.try_clone() {
            Ok(audit) => audit,
            Err(err) => {
                eprintln!("Failed to clone application log handle for audit delivery: {err}");
                return try_init_builder(builder, level, None, None);
            }
        };
        match AsyncFileWriter::spawn(file, FILE_LOG_QUEUE_CAPACITY, counters()) {
            Ok((writer, _worker)) => {
                file_control = Some(writer.control());
                builder.target(Target::Pipe(Box::new(writer)));
                match AsyncFileWriter::spawn(audit, FILE_LOG_QUEUE_CAPACITY, audit_counters()) {
                    Ok((writer, _worker)) => audit_writer = Some(writer),
                    Err(err) => eprintln!(
                        "Failed to start application audit log writer: {err}; audit records will use the application log queue"
                    ),
                }
            }
            Err(err) => eprintln!("Failed to start application log writer: {err}; using stderr"),
        }
    }
    // else → default (stderr)

    try_init_builder(builder, level, audit_writer, file_control)
}

fn open_log_file(log_file: &str) -> std::io::Result<File> {
    let file = {
        let mut options = OpenOptions::new();
        options.create(true).append(true);
        #[cfg(unix)]
        {
            options.mode(0o640).custom_flags(libc::O_NOFOLLOW);
        }
        options.open(log_file)?
    };

    if !file.metadata()?.is_file() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "application log path is not a regular file",
        ));
    }

    #[cfg(unix)]
    file.set_permissions(std::fs::Permissions::from_mode(0o640))?;

    Ok(file)
}

struct ApplicationLogger {
    application: env_logger::Logger,
    audit_writer: Option<Mutex<AsyncFileWriter>>,
}

impl log::Log for ApplicationLogger {
    fn enabled(&self, metadata: &log::Metadata<'_>) -> bool {
        log::Log::enabled(&self.application, metadata)
    }

    fn log(&self, record: &log::Record<'_>) {
        if should_passthrough_raw_json_target(record.target())
            && let Some(writer) = &self.audit_writer
        {
            match writer.try_lock() {
                Ok(mut writer) => {
                    if let Err(err) = writer.write_all(format!("{}\n", record.args()).as_bytes()) {
                        eprintln!("Failed to enqueue security audit record: {err}");
                        record_dropped_audit_message();
                    }
                }
                Err(std::sync::TryLockError::Poisoned(_) | std::sync::TryLockError::WouldBlock) => {
                    record_dropped_audit_message()
                }
            }
            return;
        }
        log::Log::log(&self.application, record);
    }

    fn flush(&self) {
        log::Log::flush(&self.application);
    }
}

fn try_init_builder(
    mut builder: Builder,
    effective_level: LevelFilter,
    audit_writer: Option<AsyncFileWriter>,
    file_control: Option<std::sync::Arc<FileLogControl>>,
) -> LoggerInitStatus {
    let logger = ApplicationLogger {
        application: builder.build(),
        audit_writer: audit_writer.map(Mutex::new),
    };
    let audit_control = logger.audit_writer.as_ref().map(|writer| {
        writer
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .control()
    });
    match log::set_boxed_logger(Box::new(logger)) {
        Ok(()) => {
            if let Some(control) = file_control {
                install_file_log_control(control);
            }
            if let Some(control) = audit_control {
                install_file_log_control(control);
            }
            log::set_max_level(effective_level);
            LoggerInitStatus::Initialized
        }
        Err(_) => LoggerInitStatus::AlreadyInitialized,
    }
}

pub fn set_log_level(level: &str) -> Result<(), LogLevelError> {
    let level = parse_log_level_filter(level)?;
    log::set_max_level(level);
    Ok(())
}

fn parse_log_level_filter(level: &str) -> Result<LevelFilter, LogLevelError> {
    match level.to_ascii_lowercase().as_str() {
        "trace" => Ok(LevelFilter::Trace),
        "debug" => Ok(LevelFilter::Debug),
        "info" => Ok(LevelFilter::Info),
        "warn" => Ok(LevelFilter::Warn),
        "error" => Ok(LevelFilter::Error),
        "off" => Ok(LevelFilter::Off),
        _ => Err(LogLevelError::new(level)),
    }
}

#[cfg(all(test, unix))]
mod tests {
    use std::{
        fs, io,
        os::unix::fs::PermissionsExt,
        sync::{Arc, Mutex, mpsc},
        thread,
        time::Duration,
    };

    use super::{ApplicationLogger, open_log_file};
    use crate::logger::file_writer::{AsyncFileWriter, FILE_LOG_QUEUE_CAPACITY, audit_counters};

    fn emit_audit(logger: &ApplicationLogger, message: &str) {
        let args = format_args!("{message}");
        let record = log::Record::builder()
            .target(crate::logger::CONTROL_API_AUDIT_LOG_TARGET)
            .level(log::Level::Info)
            .args(args)
            .build();
        log::Log::log(logger, &record);
    }

    struct RejectApplicationWrites;
    impl std::io::Write for RejectApplicationWrites {
        fn write(&mut self, _: &[u8]) -> std::io::Result<usize> {
            panic!("audit event entered application queue");
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn audit_records_use_the_separate_bounded_writer() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("audit.log");
        let file = open_log_file(path.to_str().expect("path")).expect("file");
        let (writer, worker) =
            AsyncFileWriter::spawn(file, FILE_LOG_QUEUE_CAPACITY, audit_counters())
                .expect("writer");
        let mut builder = env_logger::Builder::new();
        builder.target(env_logger::Target::Pipe(Box::new(RejectApplicationWrites)));
        let logger = ApplicationLogger {
            application: builder.build(),
            audit_writer: Some(Mutex::new(writer)),
        };
        emit_audit(&logger, "{\"audit\":true}");
        drop(logger);
        worker.join().expect("writer thread");
        assert_eq!(
            fs::read_to_string(path).expect("audit contents"),
            "{\"audit\":true}\n"
        );
    }

    struct BlockedWriter {
        started: Option<mpsc::Sender<()>>,
        release: mpsc::Receiver<()>,
    }

    impl io::Write for BlockedWriter {
        fn write(&mut self, bytes: &[u8]) -> io::Result<usize> {
            if let Some(started) = self.started.take() {
                started.send(()).expect("signal writer start");
                self.release.recv().expect("release blocked writer");
            }
            Ok(bytes.len())
        }

        fn flush(&mut self) -> io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn blocked_audit_files_do_not_block_logging_callers() {
        let (started_tx, started_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let (writer, worker) = AsyncFileWriter::spawn(
            BlockedWriter {
                started: Some(started_tx),
                release: release_rx,
            },
            1,
            audit_counters(),
        )
        .expect("writer");
        let mut builder = env_logger::Builder::new();
        builder.target(env_logger::Target::Pipe(Box::new(RejectApplicationWrites)));
        let logger = Arc::new(ApplicationLogger {
            application: builder.build(),
            audit_writer: Some(Mutex::new(writer)),
        });

        emit_audit(&logger, "first");
        started_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("audit writer entered blocked file write");
        emit_audit(&logger, "queued");

        let dropped_before = crate::logger::file_log_stats().audit_dropped_messages;
        let request_logger = Arc::clone(&logger);
        let (returned_tx, returned_rx) = mpsc::channel();
        let request = thread::spawn(move || {
            emit_audit(&request_logger, "dropped when full");
            returned_tx.send(()).expect("signal request returned");
        });
        returned_rx
            .recv_timeout(Duration::from_secs(1))
            .expect("audit log call must not wait for the file");
        request.join().expect("request thread");
        assert!(
            crate::logger::file_log_stats().audit_dropped_messages > dropped_before,
            "a full audit queue increments the audit drop counter"
        );

        release_tx.send(()).expect("release writer");
        drop(logger);
        worker.join().expect("writer thread");
    }

    #[test]
    fn open_log_file_tightens_preexisting_permissions() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = dir.path().join("application.log");
        fs::write(&path, b"existing log\n").expect("seed log");
        fs::set_permissions(&path, fs::Permissions::from_mode(0o666)).expect("set permissive mode");

        let file = open_log_file(path.to_str().expect("log path")).expect("open log");
        assert_eq!(
            file.metadata().expect("metadata").permissions().mode() & 0o777,
            0o640
        );
    }
}
