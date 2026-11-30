use std::sync::OnceLock;

use super::*;

#[cfg(target_os = "linux")]
const CGROUP_V2_CPU_MAX: &str = "/sys/fs/cgroup/cpu.max";
#[cfg(target_os = "linux")]
const CGROUP_V1_CPU_QUOTA: &str = "/sys/fs/cgroup/cpu/cpu.cfs_quota_us";
#[cfg(target_os = "linux")]
const CGROUP_V1_CPU_PERIOD: &str = "/sys/fs/cgroup/cpu/cpu.cfs_period_us";

static AVAILABLE_DATA_PLANE_CPUS: OnceLock<usize> = OnceLock::new();
static AVAILABLE_DATA_PLANE_FILE_DESCRIPTORS: OnceLock<Option<usize>> = OnceLock::new();
static DATA_PLANE_CORE_IDS: OnceLock<Option<Vec<core_affinity::CoreId>>> = OnceLock::new();

pub fn available_data_plane_cpus() -> usize {
    *AVAILABLE_DATA_PLANE_CPUS.get_or_init(detect_available_data_plane_cpus)
}

pub fn pin_data_plane_thread(worker_slot: usize) {
    let core_ids = DATA_PLANE_CORE_IDS.get_or_init(core_affinity::get_core_ids);
    let Some(core_ids) = core_ids.as_ref().filter(|core_ids| !core_ids.is_empty()) else {
        log::warn!("Worker pinning requested but no core is available");
        return;
    };
    let core_id = core_ids[worker_slot % core_ids.len()];
    if !core_affinity::set_for_current(core_id) {
        log::warn!(
            "Failed to pin worker slot {} to core {}",
            worker_slot,
            core_id.id
        );
    }
}

fn detect_available_data_plane_cpus() -> usize {
    let affinity_limit = std::thread::available_parallelism()
        .map(std::num::NonZeroUsize::get)
        .unwrap_or(1);

    cgroup_cpu_limit()
        .map_or(affinity_limit, |limit| affinity_limit.min(limit))
        .max(1)
}

pub fn available_data_plane_file_descriptors() -> Option<usize> {
    *AVAILABLE_DATA_PLANE_FILE_DESCRIPTORS.get_or_init(detect_file_descriptor_limit)
}

#[cfg(unix)]
fn detect_file_descriptor_limit() -> Option<usize> {
    let mut limit = std::mem::MaybeUninit::<libc::rlimit>::uninit();
    // SAFETY: `getrlimit` initializes the provided `rlimit` on success.
    if unsafe { libc::getrlimit(libc::RLIMIT_NOFILE, limit.as_mut_ptr()) } != 0 {
        return None;
    }
    // SAFETY: the successful call above initialized `limit`.
    let limit = unsafe { limit.assume_init() }.rlim_cur;
    if limit == libc::RLIM_INFINITY {
        return None;
    }
    usize::try_from(limit).ok()
}

#[cfg(not(unix))]
fn detect_file_descriptor_limit() -> Option<usize> {
    None
}

#[cfg(target_os = "linux")]
fn cgroup_cpu_limit() -> Option<usize> {
    cgroup_v2_cpu_limit().or_else(cgroup_v1_cpu_limit)
}

#[cfg(not(target_os = "linux"))]
fn cgroup_cpu_limit() -> Option<usize> {
    None
}

#[cfg(target_os = "linux")]
fn cgroup_v2_cpu_limit() -> Option<usize> {
    let value = std::fs::read_to_string(CGROUP_V2_CPU_MAX).ok()?;
    let mut fields = value.split_whitespace();
    let quota = fields.next()?;
    if quota == "max" {
        return None;
    }
    cpu_quota_limit(quota.parse().ok()?, fields.next()?.parse().ok()?)
}

#[cfg(target_os = "linux")]
fn cgroup_v1_cpu_limit() -> Option<usize> {
    let quota = std::fs::read_to_string(CGROUP_V1_CPU_QUOTA)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    let period = std::fs::read_to_string(CGROUP_V1_CPU_PERIOD)
        .ok()?
        .trim()
        .parse()
        .ok()?;
    cpu_quota_limit(quota, period)
}

#[cfg(target_os = "linux")]
fn cpu_quota_limit(quota: i64, period: i64) -> Option<usize> {
    if quota <= 0 || period <= 0 {
        return None;
    }
    let limit = quota / period + i64::from(quota % period != 0);
    usize::try_from(limit).ok()
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct Log {
    pub level: String,
    pub file: LogFile,
    pub format: LogFormat,
    pub access: AccessLog,
}

impl Default for Log {
    fn default() -> Self {
        Self {
            level: "info".to_string(),
            file: LogFile::default(),
            format: LogFormat::Plain,
            access: AccessLog::default(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct AccessLog {
    pub mode: AccessLogMode,
    pub sample_ratio: f64,
}

impl AccessLog {
    pub fn should_log_success(self, request_id: u64) -> bool {
        match self.mode {
            AccessLogMode::ErrorsOnly => false,
            AccessLogMode::Full => true,
            AccessLogMode::Sampled => {
                if self.sample_ratio <= 0.0 {
                    return false;
                }
                if self.sample_ratio >= 1.0 {
                    return true;
                }
                let sample = request_id.wrapping_mul(0x9e37_79b9_7f4a_7c15);
                (sample as f64) < self.sample_ratio * (u64::MAX as f64)
            }
        }
    }
}

impl Default for AccessLog {
    fn default() -> Self {
        Self {
            mode: AccessLogMode::ErrorsOnly,
            sample_ratio: 0.01,
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone, Copy, Default, Eq, PartialEq)]
#[serde(rename_all = "snake_case")]
pub enum AccessLogMode {
    #[default]
    ErrorsOnly,
    Sampled,
    Full,
}

#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(rename_all = "lowercase")]
pub enum LogFormat {
    #[default]
    Plain,
    Json,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct LogFile {
    pub enabled: bool,
    pub path: String,
}

impl Default for LogFile {
    fn default() -> Self {
        Self {
            enabled: false,
            path: "/var/log/impulse/impulse.log".to_string(),
        }
    }
}

#[derive(Debug, Deserialize, Serialize, Clone)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct Performance {
    pub worker_threads: usize,
    /// Whether `worker_threads` was set in the source configuration.
    #[serde(skip)]
    pub worker_threads_explicit: bool,
    pub control_plane_threads: usize,
    pub packet_shards_per_worker: usize,
    pub packet_shard_queue_capacity: usize,
    pub packet_shard_queue_max_bytes: usize,
    pub reuseport: bool,
    #[serde(alias = "pin_workers")]
    pub pin_http3_workers: bool,
    pub global_inflight_limit: usize,
    pub per_upstream_inflight_limit: usize,
    pub inflight_acquire_wait_ms: u64,
    pub backend_timeout_ms: u64,
    pub backend_connect_timeout_ms: u64,
    pub backend_body_idle_timeout_ms: u64,
    pub backend_body_total_timeout_ms: u64,
    pub backend_total_request_timeout_ms: u64,
    pub shutdown_drain_timeout_ms: u64,
    pub udp_recv_buffer_bytes: usize,
    pub udp_send_buffer_bytes: usize,
    pub h2_pool_max_idle_per_backend: usize,
    pub h2_pool_idle_timeout_ms: u64,
    pub h2_stream_window_bytes: u32,
    pub h2_connection_window_bytes: u32,
    pub backend_dns_refresh_enabled: bool,
    pub backend_dns_refresh_interval_ms: u64,
    pub per_backend_inflight_limit: usize,
    pub connection_rate_limit_enabled: bool,
    pub connection_rate_limit_exact_global: bool,
    pub new_connections_per_sec: u32,
    pub new_connections_burst: u32,
    pub max_active_connections: usize,
    pub quic_max_idle_timeout_ms: u64,
    pub quic_initial_max_data: u64,
    pub quic_initial_max_stream_data: u64,
    pub quic_initial_max_streams_bidi: u64,
    pub quic_initial_max_streams_uni: u64,
    pub max_response_body_bytes: usize,
    pub max_request_body_bytes: usize,
    pub request_buffer_global_cap_bytes: usize,
    pub unknown_length_response_prebuffer_bytes: usize,
    pub client_body_idle_timeout_ms: u64,
}

impl Default for Performance {
    fn default() -> Self {
        Self {
            worker_threads: available_data_plane_cpus(),
            worker_threads_explicit: false,
            control_plane_threads: 2,
            packet_shards_per_worker: 1,
            packet_shard_queue_capacity: 2048,
            packet_shard_queue_max_bytes: 64 * 1024 * 1024,
            reuseport: true,
            pin_http3_workers: false,
            global_inflight_limit: 4096,
            per_upstream_inflight_limit: 1024,
            inflight_acquire_wait_ms: 0,
            backend_timeout_ms: 2_000,
            backend_connect_timeout_ms: 500,
            backend_body_idle_timeout_ms: 2_000,
            backend_body_total_timeout_ms: 30_000,
            backend_total_request_timeout_ms: 35_000,
            shutdown_drain_timeout_ms: 5_000,
            udp_recv_buffer_bytes: 8 * 1024 * 1024,
            udp_send_buffer_bytes: 8 * 1024 * 1024,
            h2_pool_max_idle_per_backend: 256,
            h2_pool_idle_timeout_ms: 90_000,
            h2_stream_window_bytes: 8 * 1024 * 1024,
            h2_connection_window_bytes: 8 * 1024 * 1024,
            backend_dns_refresh_enabled: false,
            backend_dns_refresh_interval_ms: 30_000,
            per_backend_inflight_limit: 64,
            connection_rate_limit_enabled: true,
            connection_rate_limit_exact_global: false,
            new_connections_per_sec: 2000,
            new_connections_burst: 500,
            max_active_connections: 20_000,
            quic_max_idle_timeout_ms: 5_000,
            quic_initial_max_data: 10_000_000,
            quic_initial_max_stream_data: 1_000_000,
            quic_initial_max_streams_bidi: 100,
            quic_initial_max_streams_uni: 100,
            max_response_body_bytes: 100 * 1024 * 1024,
            max_request_body_bytes: 1_000_000,
            request_buffer_global_cap_bytes: 64 * 1024 * 1024,
            unknown_length_response_prebuffer_bytes: 2 * 1024 * 1024,
            client_body_idle_timeout_ms: 10_000,
        }
    }
}
