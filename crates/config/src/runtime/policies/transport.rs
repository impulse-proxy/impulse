use std::time::Duration;

use super::{RuntimeBackendDnsPolicy, config_invalid};
use crate::{
    config::{
        Listen, Performance, available_data_plane_cpus, available_data_plane_file_descriptors,
    },
    runtime::RuntimeConfigError,
};

fn require_nonzero_u64(name: &str, value: u64) -> Result<(), RuntimeConfigError> {
    if value == 0 {
        return Err(config_invalid(format!("{name} must be greater than 0")));
    }
    Ok(())
}

fn require_nonzero_usize(name: &str, value: usize) -> Result<(), RuntimeConfigError> {
    if value == 0 {
        return Err(config_invalid(format!("{name} must be greater than 0")));
    }
    Ok(())
}

fn require_nonzero_u32(name: &str, value: u32) -> Result<(), RuntimeConfigError> {
    if value == 0 {
        return Err(config_invalid(format!("{name} must be greater than 0")));
    }
    Ok(())
}

const H2_MAX_WINDOW_BYTES: u32 = (1 << 31) - 1;

pub const fn http3_execution_units_per_worker(packet_shards: usize) -> usize {
    match packet_shards {
        0 | 1 => 1,
        shards => shards.saturating_add(1),
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeTransportPolicy {
    pub worker_threads: usize,
    pub worker_threads_explicit: bool,
    pub topology: RuntimeDataPlaneTopology,
    pub control_plane_threads: usize,
    pub packet_shards_per_worker: usize,
    pub packet_shard_queue_capacity: usize,
    pub packet_shard_queue_max_bytes: usize,
    pub reuseport: bool,
    pub pin_http3_workers: bool,
    pub udp_recv_buffer_bytes: usize,
    pub udp_send_buffer_bytes: usize,
    pub connection_rate_limit_enabled: bool,
    pub connection_rate_limit_exact_global: bool,
    pub new_connections_per_sec: u32,
    pub new_connections_burst: u32,
    pub quic_initial_max_data: u64,
    pub quic_initial_max_stream_data: u64,
    pub quic_initial_max_streams_bidi: u64,
    pub quic_initial_max_streams_uni: u64,
    pub max_response_body_bytes: usize,
    pub max_request_body_bytes: usize,
    pub request_buffer_global_cap_bytes: usize,
    pub unknown_length_response_prebuffer_bytes: usize,
    pub connection_limits: RuntimeConnectionLimits,
    pub backend_connections: RuntimeBackendConnectionPolicy,
    pub backend_dns: RuntimeBackendDnsPolicy,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeDataPlaneTopology {
    pub cpu_capacity: usize,
    pub listener_count: usize,
    pub pingora_listener_groups: usize,
    pub http3_listener_groups: usize,
    pub configured_worker_threads: usize,
    pub worker_threads_explicit: bool,
    pub automatic_worker_budget: usize,
    pub worker_budget: usize,
    pub file_descriptor_worker_capacity: Option<usize>,
    pub effective_worker_budget: usize,
    pub listener_workers: Vec<RuntimeListenerWorkerAllocation>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeListenerWorkerAllocation {
    pub listener_index: usize,
    pub pingora_workers: usize,
    pub http3_workers: usize,
    pub http3_worker_slot_base: usize,
    pub pingora_worker_slot_base: usize,
}

impl RuntimeDataPlaneTopology {
    pub fn pingora_worker_count(&self) -> usize {
        self.listener_workers
            .iter()
            .map(|listener| listener.pingora_workers)
            .sum()
    }

    pub fn http3_worker_count(&self) -> usize {
        self.listener_workers
            .iter()
            .map(|listener| listener.http3_workers)
            .sum()
    }

    /// Returns the effective total and each listener's per-worker pool capacity.
    pub fn distribute_pingora_idle_capacity(&self, limited_capacity: usize) -> (usize, Vec<usize>) {
        let mut per_worker_by_listener = vec![0; self.listener_workers.len()];
        let total_workers = self.pingora_worker_count();
        if limited_capacity == 0 || total_workers == 0 {
            return (0, per_worker_by_listener);
        }

        if limited_capacity < total_workers {
            if let Some(allocation) = self
                .listener_workers
                .iter()
                .filter(|allocation| {
                    allocation.pingora_workers > 0 && allocation.pingora_workers <= limited_capacity
                })
                .min_by_key(|allocation| allocation.pingora_workers)
            {
                per_worker_by_listener[allocation.listener_index] = 1;
            }
        } else {
            let per_worker_capacity = limited_capacity / total_workers;
            let mut remaining_capacity = limited_capacity % total_workers;
            for allocation in &self.listener_workers {
                if allocation.pingora_workers == 0 {
                    continue;
                }
                let per_worker = &mut per_worker_by_listener[allocation.listener_index];
                *per_worker = per_worker_capacity;
                if remaining_capacity >= allocation.pingora_workers {
                    *per_worker += 1;
                    remaining_capacity -= allocation.pingora_workers;
                }
            }
        }

        let effective_capacity = self
            .listener_workers
            .iter()
            .map(|allocation| {
                allocation
                    .pingora_workers
                    .saturating_mul(per_worker_by_listener[allocation.listener_index])
            })
            .fold(0usize, usize::saturating_add);
        (effective_capacity, per_worker_by_listener)
    }

    fn calculate(
        performance: &Performance,
        listeners: &[Listen],
    ) -> Result<Self, RuntimeConfigError> {
        let cpu_capacity = available_data_plane_cpus();
        let mut listener_workers = listeners
            .iter()
            .enumerate()
            .map(|(listener_index, _)| RuntimeListenerWorkerAllocation {
                listener_index,
                pingora_workers: 0,
                http3_workers: 0,
                http3_worker_slot_base: 0,
                pingora_worker_slot_base: 0,
            })
            .collect::<Vec<_>>();
        let mut groups = Vec::new();
        for (listener_index, listener) in listeners.iter().enumerate() {
            if matches!(listener.protocol.as_str(), "http1" | "http2" | "http3") {
                groups.push((listener_index, false));
            }
            if listener.protocol == "http3" {
                groups.push((listener_index, true));
            }
        }
        let pingora_listener_groups = groups.iter().filter(|(_, http3)| !http3).count();
        let http3_listener_groups = groups.len() - pingora_listener_groups;
        let packet_shards_per_worker = performance.packet_shards_per_worker.max(1);
        // Sharded HTTP/3 workers use one dispatcher plus one thread per packet shard.
        let http3_worker_cost = http3_execution_units_per_worker(packet_shards_per_worker);
        let minimum_worker_budget = pingora_listener_groups
            .saturating_add(http3_listener_groups.saturating_mul(http3_worker_cost));
        let worker_threads_explicit = performance.worker_threads_explicit;
        let automatic_worker_budget = cpu_capacity;
        let worker_budget = if worker_threads_explicit {
            performance.worker_threads
        } else {
            automatic_worker_budget
        };
        if worker_threads_explicit && worker_budget < minimum_worker_budget {
            return Err(config_invalid(format!(
                "performance.worker_threads={} is below the minimum of {} data-plane slots required by the configured listener/protocol groups ({})",
                worker_budget,
                minimum_worker_budget,
                worker_budget_requirement(
                    pingora_listener_groups,
                    http3_listener_groups,
                    http3_worker_cost,
                    packet_shards_per_worker,
                )
            )));
        }
        // Reserve half the soft descriptor table for listener and connection
        // descriptors; bound worker allocation with the other half.
        let file_descriptor_worker_capacity =
            available_data_plane_file_descriptors().map(|limit| limit / 2);
        let resource_limited_worker_budget =
            worker_budget.min(file_descriptor_worker_capacity.unwrap_or(usize::MAX));
        if resource_limited_worker_budget < minimum_worker_budget {
            let limit_description = if file_descriptor_worker_capacity
                .is_some_and(|capacity| capacity < minimum_worker_budget)
            {
                format!(
                    "file descriptor limit allows {resource_limited_worker_budget} data-plane workers"
                )
            } else {
                format!(
                    "available CPU capacity allows {resource_limited_worker_budget} data-plane workers"
                )
            };
            return Err(config_invalid(format!(
                "{limit_description}, fewer than the minimum of {} data-plane slots required by the configured listener/protocol topology ({})",
                minimum_worker_budget,
                worker_budget_requirement(
                    pingora_listener_groups,
                    http3_listener_groups,
                    http3_worker_cost,
                    packet_shards_per_worker,
                )
            )));
        }
        let effective_worker_budget = resource_limited_worker_budget;
        if !groups.is_empty() {
            let workers_per_group = effective_worker_budget / minimum_worker_budget;
            let mut remaining_workers = effective_worker_budget % minimum_worker_budget;
            for (listener_index, http3) in groups.iter().copied() {
                let worker_cost = if http3 { http3_worker_cost } else { 1 };
                let has_extra_worker = remaining_workers >= worker_cost;
                let workers = workers_per_group + usize::from(has_extra_worker);
                if has_extra_worker {
                    remaining_workers -= worker_cost;
                }
                let allocation = &mut listener_workers[listener_index];
                if http3 {
                    allocation.http3_workers = workers;
                } else {
                    allocation.pingora_workers = workers;
                }
            }
            if remaining_workers > 0 {
                let workers_per_pingora_group = remaining_workers / pingora_listener_groups;
                let extra_pingora_workers = remaining_workers % pingora_listener_groups;
                for (group_index, (listener_index, _)) in
                    groups.iter().filter(|(_, http3)| !http3).enumerate()
                {
                    let allocation = &mut listener_workers[*listener_index];
                    allocation.pingora_workers = allocation
                        .pingora_workers
                        .saturating_add(workers_per_pingora_group)
                        .saturating_add(usize::from(group_index < extra_pingora_workers));
                }
            }
        }

        let mut http3_worker_slot_base = 0usize;
        for allocation in &mut listener_workers {
            allocation.http3_worker_slot_base = http3_worker_slot_base;
            http3_worker_slot_base = http3_worker_slot_base
                .saturating_add(allocation.http3_workers.saturating_mul(http3_worker_cost));
        }
        let mut pingora_worker_slot_base = http3_worker_slot_base;
        for allocation in &mut listener_workers {
            allocation.pingora_worker_slot_base = pingora_worker_slot_base;
            pingora_worker_slot_base =
                pingora_worker_slot_base.saturating_add(allocation.pingora_workers);
        }

        Ok(Self {
            cpu_capacity,
            listener_count: listeners.len(),
            pingora_listener_groups,
            http3_listener_groups,
            configured_worker_threads: performance.worker_threads,
            worker_threads_explicit,
            automatic_worker_budget,
            worker_budget,
            file_descriptor_worker_capacity,
            effective_worker_budget,
            listener_workers,
        })
    }
}

fn worker_budget_requirement(
    pingora_listener_groups: usize,
    http3_listener_groups: usize,
    http3_worker_cost: usize,
    packet_shards_per_worker: usize,
) -> String {
    let pingora_requirement =
        format!("{pingora_listener_groups} Pingora listener groups × 1 worker");
    let http3_requirement = if http3_listener_groups == 0 {
        "0 HTTP/3 listener groups".to_string()
    } else {
        let unit_label = if http3_worker_cost == 1 {
            "execution unit"
        } else {
            "execution units"
        };
        format!(
            "{http3_listener_groups} HTTP/3 listener groups × {http3_worker_cost} {unit_label} per worker (packet_shards_per_worker={packet_shards_per_worker})"
        )
    };
    format!("{pingora_requirement} plus {http3_requirement}")
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeConnectionLimits {
    pub global_inflight: usize,
    pub per_upstream_inflight: usize,
    pub per_backend: usize,
    pub max_active_connections: usize,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RuntimeBackendConnectionPolicy {
    pub max_inflight: usize,
    pub max_idle_per_backend: usize,
    pub pool_idle_timeout: Duration,
    pub connect_timeout: Duration,
    pub execution_timeout: Duration,
    pub h2_stream_window_bytes: u32,
    pub h2_connection_window_bytes: u32,
}

impl RuntimeTransportPolicy {
    pub(crate) fn normalize(
        performance: &Performance,
        listeners: &[Listen],
    ) -> Result<Self, RuntimeConfigError> {
        require_nonzero_usize("performance.worker_threads", performance.worker_threads)?;
        if performance.worker_threads > 1024 {
            return Err(config_invalid(format!(
                "performance.worker_threads={} exceeds the maximum of 1024",
                performance.worker_threads
            )));
        }
        require_nonzero_usize(
            "performance.control_plane_threads",
            performance.control_plane_threads,
        )?;
        if performance.control_plane_threads > 1024 {
            return Err(config_invalid(format!(
                "performance.control_plane_threads={} exceeds the maximum of 1024",
                performance.control_plane_threads
            )));
        }
        require_nonzero_usize(
            "performance.packet_shards_per_worker",
            performance.packet_shards_per_worker,
        )?;
        if performance.packet_shards_per_worker > 256 {
            return Err(config_invalid(format!(
                "performance.packet_shards_per_worker={} exceeds the maximum of 256",
                performance.packet_shards_per_worker
            )));
        }
        require_nonzero_usize(
            "performance.packet_shard_queue_capacity",
            performance.packet_shard_queue_capacity,
        )?;
        require_nonzero_usize(
            "performance.packet_shard_queue_max_bytes",
            performance.packet_shard_queue_max_bytes,
        )?;
        if performance.worker_threads > 1 && !performance.reuseport {
            return Err(config_invalid(
                "performance.reuseport must be true when performance.worker_threads > 1",
            ));
        }
        require_nonzero_usize(
            "performance.global_inflight_limit",
            performance.global_inflight_limit,
        )?;
        require_nonzero_usize(
            "performance.per_upstream_inflight_limit",
            performance.per_upstream_inflight_limit,
        )?;
        require_nonzero_usize(
            "performance.per_backend_inflight_limit",
            performance.per_backend_inflight_limit,
        )?;
        require_nonzero_usize(
            "performance.udp_recv_buffer_bytes",
            performance.udp_recv_buffer_bytes,
        )?;
        require_nonzero_usize(
            "performance.udp_send_buffer_bytes",
            performance.udp_send_buffer_bytes,
        )?;
        require_nonzero_usize(
            "performance.h2_pool_max_idle_per_backend",
            performance.h2_pool_max_idle_per_backend,
        )?;
        require_nonzero_u32(
            "performance.h2_stream_window_bytes",
            performance.h2_stream_window_bytes,
        )?;
        require_nonzero_u32(
            "performance.h2_connection_window_bytes",
            performance.h2_connection_window_bytes,
        )?;
        if performance.h2_stream_window_bytes > H2_MAX_WINDOW_BYTES {
            return Err(config_invalid(format!(
                "performance.h2_stream_window_bytes={} exceeds the HTTP/2 maximum of {H2_MAX_WINDOW_BYTES}",
                performance.h2_stream_window_bytes
            )));
        }
        if performance.h2_connection_window_bytes > H2_MAX_WINDOW_BYTES {
            return Err(config_invalid(format!(
                "performance.h2_connection_window_bytes={} exceeds the HTTP/2 maximum of {H2_MAX_WINDOW_BYTES}",
                performance.h2_connection_window_bytes
            )));
        }
        if performance.connection_rate_limit_enabled {
            require_nonzero_u32(
                "performance.new_connections_per_sec",
                performance.new_connections_per_sec,
            )?;
            require_nonzero_u32(
                "performance.new_connections_burst",
                performance.new_connections_burst,
            )?;
        }
        require_nonzero_usize(
            "performance.max_active_connections",
            performance.max_active_connections,
        )?;
        require_nonzero_u64(
            "performance.quic_initial_max_data",
            performance.quic_initial_max_data,
        )?;
        require_nonzero_u64(
            "performance.quic_initial_max_stream_data",
            performance.quic_initial_max_stream_data,
        )?;
        if performance.quic_initial_max_stream_data > performance.quic_initial_max_data {
            return Err(config_invalid(format!(
                "performance.quic_initial_max_stream_data ({}) must be <= quic_initial_max_data ({})",
                performance.quic_initial_max_stream_data, performance.quic_initial_max_data
            )));
        }
        require_nonzero_u64(
            "performance.quic_initial_max_streams_bidi",
            performance.quic_initial_max_streams_bidi,
        )?;
        require_nonzero_u64(
            "performance.quic_initial_max_streams_uni",
            performance.quic_initial_max_streams_uni,
        )?;
        require_nonzero_usize(
            "performance.max_response_body_bytes",
            performance.max_response_body_bytes,
        )?;
        require_nonzero_usize(
            "performance.max_request_body_bytes",
            performance.max_request_body_bytes,
        )?;
        require_nonzero_usize(
            "performance.request_buffer_global_cap_bytes",
            performance.request_buffer_global_cap_bytes,
        )?;
        require_nonzero_usize(
            "performance.unknown_length_response_prebuffer_bytes",
            performance.unknown_length_response_prebuffer_bytes,
        )?;
        if performance.max_request_body_bytes > performance.quic_initial_max_stream_data as usize {
            return Err(config_invalid(format!(
                "performance.max_request_body_bytes ({}) must be <= quic_initial_max_stream_data ({})",
                performance.max_request_body_bytes, performance.quic_initial_max_stream_data
            )));
        }
        if performance.request_buffer_global_cap_bytes < performance.max_request_body_bytes {
            return Err(config_invalid(format!(
                "performance.request_buffer_global_cap_bytes ({}) must be >= max_request_body_bytes ({})",
                performance.request_buffer_global_cap_bytes, performance.max_request_body_bytes
            )));
        }
        if performance.unknown_length_response_prebuffer_bytes > performance.max_response_body_bytes
        {
            return Err(config_invalid(format!(
                "performance.unknown_length_response_prebuffer_bytes ({}) must be <= max_response_body_bytes ({})",
                performance.unknown_length_response_prebuffer_bytes,
                performance.max_response_body_bytes
            )));
        }

        Ok(Self {
            worker_threads: performance.worker_threads,
            worker_threads_explicit: performance.worker_threads_explicit,
            topology: RuntimeDataPlaneTopology::calculate(performance, listeners)?,
            control_plane_threads: performance.control_plane_threads,
            packet_shards_per_worker: performance.packet_shards_per_worker,
            packet_shard_queue_capacity: performance.packet_shard_queue_capacity,
            packet_shard_queue_max_bytes: performance.packet_shard_queue_max_bytes,
            reuseport: performance.reuseport,
            pin_http3_workers: performance.pin_http3_workers,
            udp_recv_buffer_bytes: performance.udp_recv_buffer_bytes,
            udp_send_buffer_bytes: performance.udp_send_buffer_bytes,
            connection_rate_limit_enabled: performance.connection_rate_limit_enabled,
            connection_rate_limit_exact_global: performance.connection_rate_limit_exact_global,
            new_connections_per_sec: performance.new_connections_per_sec,
            new_connections_burst: performance.new_connections_burst,
            quic_initial_max_data: performance.quic_initial_max_data,
            quic_initial_max_stream_data: performance.quic_initial_max_stream_data,
            quic_initial_max_streams_bidi: performance.quic_initial_max_streams_bidi,
            quic_initial_max_streams_uni: performance.quic_initial_max_streams_uni,
            max_response_body_bytes: performance.max_response_body_bytes,
            max_request_body_bytes: performance.max_request_body_bytes,
            request_buffer_global_cap_bytes: performance.request_buffer_global_cap_bytes,
            unknown_length_response_prebuffer_bytes: performance
                .unknown_length_response_prebuffer_bytes,
            connection_limits: RuntimeConnectionLimits {
                global_inflight: performance.global_inflight_limit,
                per_upstream_inflight: performance.per_upstream_inflight_limit,
                per_backend: performance.per_backend_inflight_limit,
                max_active_connections: performance.max_active_connections,
            },
            backend_connections: RuntimeBackendConnectionPolicy {
                max_inflight: performance
                    .per_backend_inflight_limit
                    .saturating_mul(performance.worker_threads.max(1)),
                max_idle_per_backend: performance.h2_pool_max_idle_per_backend,
                pool_idle_timeout: Duration::from_millis(performance.h2_pool_idle_timeout_ms),
                connect_timeout: Duration::from_millis(performance.backend_connect_timeout_ms),
                execution_timeout: Duration::from_millis(performance.backend_timeout_ms),
                h2_stream_window_bytes: performance.h2_stream_window_bytes,
                h2_connection_window_bytes: performance.h2_connection_window_bytes,
            },
            backend_dns: RuntimeBackendDnsPolicy::from_performance(performance),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::config::Performance;

    fn valid_performance() -> Performance {
        Performance::default()
    }

    #[test]
    fn normalize_preserves_worker_and_control_plane_thread_values() {
        let mut performance = valid_performance();
        performance.worker_threads = 8;
        performance.control_plane_threads = 3;
        performance.packet_shards_per_worker = 2;
        performance.reuseport = true;

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.worker_threads, 8);
        assert_eq!(policy.control_plane_threads, 3);
        assert_eq!(policy.packet_shards_per_worker, 2);
        assert!(policy.reuseport);
    }

    #[test]
    fn topology_rejects_explicit_worker_budget_below_listener_group_minimum() {
        let performance = Performance {
            worker_threads: 1,
            worker_threads_explicit: true,
            ..Performance::default()
        };
        let listeners = [crate::config::Listen {
            protocol: "http3".to_string(),
            ..crate::config::Listen::default()
        }];

        let err = RuntimeDataPlaneTopology::calculate(&performance, &listeners)
            .expect_err("one http3 listener requires Pingora and HTTP/3 workers");

        assert_eq!(
            err.to_string(),
            "config_invalid: performance.worker_threads=1 is below the minimum of 2 data-plane slots required by the configured listener/protocol groups (1 Pingora listener groups × 1 worker plus 1 HTTP/3 listener groups × 1 execution unit per worker (packet_shards_per_worker=1))"
        );
    }

    #[test]
    fn topology_assigns_remaining_budget_to_pingora_after_http3_minimum() {
        let listeners = [crate::config::Listen {
            protocol: "http3".to_string(),
            ..crate::config::Listen::default()
        }];

        for (worker_threads, pingora_workers) in [(4, 1), (5, 2), (6, 3)] {
            let performance = Performance {
                worker_threads,
                worker_threads_explicit: true,
                packet_shards_per_worker: 2,
                ..Performance::default()
            };
            let topology = RuntimeDataPlaneTopology::calculate(&performance, &listeners)
                .expect("worker budget must fit the listener groups");

            assert_eq!(
                topology.listener_workers[0].pingora_workers,
                pingora_workers
            );
            assert_eq!(topology.listener_workers[0].http3_workers, 1);
        }
    }

    #[test]
    fn topology_keeps_one_shard_default_and_distributes_budget_to_pingora() {
        let performance = Performance {
            worker_threads: 4,
            worker_threads_explicit: true,
            ..Performance::default()
        };
        let listeners = [crate::config::Listen {
            protocol: "http3".to_string(),
            ..crate::config::Listen::default()
        }];

        let topology = RuntimeDataPlaneTopology::calculate(&performance, &listeners)
            .expect("one-shard topology");

        assert_eq!(performance.packet_shards_per_worker, 1);
        assert_eq!(topology.listener_workers[0].pingora_workers, 2);
        assert_eq!(topology.listener_workers[0].http3_workers, 2);
    }

    #[test]
    fn topology_accounts_for_multi_listener_http3_dispatchers_and_shards() {
        let performance = Performance {
            worker_threads: 10,
            worker_threads_explicit: true,
            packet_shards_per_worker: 2,
            ..Performance::default()
        };
        let listeners = [
            crate::config::Listen {
                protocol: "http3".to_string(),
                ..crate::config::Listen::default()
            },
            crate::config::Listen {
                protocol: "http3".to_string(),
                ..crate::config::Listen::default()
            },
        ];

        let topology = RuntimeDataPlaneTopology::calculate(&performance, &listeners)
            .expect("multi-listener topology");
        let execution_units = http3_execution_units_per_worker(2);
        let allocated_workers = topology.pingora_worker_count().saturating_add(
            topology
                .http3_worker_count()
                .saturating_mul(execution_units),
        );

        assert_eq!(execution_units, 3);
        assert_eq!(topology.effective_worker_budget, 10);
        assert_eq!(allocated_workers, topology.effective_worker_budget);
        assert_eq!(topology.listener_workers[0].pingora_workers, 2);
        assert_eq!(topology.listener_workers[0].http3_workers, 1);
        assert_eq!(topology.listener_workers[0].http3_worker_slot_base, 0);
        assert_eq!(topology.listener_workers[0].pingora_worker_slot_base, 6);
        assert_eq!(topology.listener_workers[1].pingora_workers, 2);
        assert_eq!(topology.listener_workers[1].http3_workers, 1);
        assert_eq!(topology.listener_workers[1].http3_worker_slot_base, 3);
        assert_eq!(topology.listener_workers[1].pingora_worker_slot_base, 8);
    }

    #[test]
    fn normalize_preserves_shard_and_queue_settings() {
        let mut performance = valid_performance();
        performance.packet_shards_per_worker = 4;
        performance.packet_shard_queue_capacity = 512;
        performance.packet_shard_queue_max_bytes = 2 * 1024 * 1024;

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.packet_shards_per_worker, 4);
        assert_eq!(policy.packet_shard_queue_capacity, 512);
        assert_eq!(policy.packet_shard_queue_max_bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn normalize_shapes_inflight_limits_and_backend_pool_capacity() {
        let mut performance = valid_performance();
        performance.worker_threads = 4;
        performance.reuseport = true;
        performance.global_inflight_limit = 1000;
        performance.per_upstream_inflight_limit = 250;
        performance.per_backend_inflight_limit = 32;
        performance.max_active_connections = 4096;

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.connection_limits.global_inflight, 1000);
        assert_eq!(policy.connection_limits.per_upstream_inflight, 250);
        assert_eq!(policy.connection_limits.per_backend, 32);
        assert_eq!(policy.backend_connections.max_inflight, 128);
        assert_eq!(policy.connection_limits.max_active_connections, 4096);
    }

    #[test]
    fn normalize_preserves_udp_buffer_sizes() {
        let mut performance = valid_performance();
        performance.udp_recv_buffer_bytes = 4 * 1024 * 1024;
        performance.udp_send_buffer_bytes = 2 * 1024 * 1024;

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.udp_recv_buffer_bytes, 4 * 1024 * 1024);
        assert_eq!(policy.udp_send_buffer_bytes, 2 * 1024 * 1024);
    }

    #[test]
    fn normalize_shapes_backend_connection_policy_from_transport_knobs() {
        let mut performance = valid_performance();
        performance.worker_threads = 3;
        performance.reuseport = true;
        performance.per_backend_inflight_limit = 20;
        performance.h2_pool_max_idle_per_backend = 11;
        performance.h2_pool_idle_timeout_ms = 7_500;
        performance.backend_connect_timeout_ms = 600;
        performance.backend_timeout_ms = 2_500;

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.backend_connections.max_inflight, 60);
        assert_eq!(policy.backend_connections.max_idle_per_backend, 11);
        assert_eq!(
            policy.backend_connections.pool_idle_timeout,
            Duration::from_millis(7_500)
        );
        assert_eq!(
            policy.backend_connections.connect_timeout,
            Duration::from_millis(600)
        );
        assert_eq!(
            policy.backend_connections.execution_timeout,
            Duration::from_millis(2_500)
        );
    }

    #[test]
    fn normalize_rejects_missing_reuseport_when_multiple_workers_are_configured() {
        let mut performance = valid_performance();
        performance.worker_threads = 2;
        performance.reuseport = false;

        let err = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect_err("normalization must fail");

        assert_eq!(err.category(), "config_invalid");
        assert_eq!(
            err.to_string(),
            "config_invalid: performance.reuseport must be true when performance.worker_threads > 1"
        );
    }

    #[test]
    fn normalize_rejects_zero_for_required_worker_and_queue_knobs() {
        let cases = [
            (
                "performance.worker_threads must be greater than 0",
                zero_worker_threads as fn(&mut Performance),
            ),
            (
                "performance.control_plane_threads must be greater than 0",
                zero_control_plane_threads as fn(&mut Performance),
            ),
            (
                "performance.packet_shards_per_worker must be greater than 0",
                zero_packet_shards_per_worker as fn(&mut Performance),
            ),
            (
                "performance.packet_shard_queue_capacity must be greater than 0",
                zero_packet_shard_queue_capacity as fn(&mut Performance),
            ),
            (
                "performance.packet_shard_queue_max_bytes must be greater than 0",
                zero_packet_shard_queue_max_bytes as fn(&mut Performance),
            ),
        ];

        for (expected, mutate) in cases {
            let mut performance = valid_performance();
            mutate(&mut performance);

            let err = RuntimeTransportPolicy::normalize(&performance, &[]).expect_err(expected);

            assert_eq!(err.category(), "config_invalid");
            assert_eq!(err.to_string(), format!("config_invalid: {expected}"));
        }
    }

    #[test]
    fn normalize_rejects_worker_and_shard_values_above_supported_bounds() {
        let cases = [
            (
                "config_invalid: performance.worker_threads=1025 exceeds the maximum of 1024",
                excessive_worker_threads as fn(&mut Performance),
            ),
            (
                "config_invalid: performance.control_plane_threads=1025 exceeds the maximum of 1024",
                excessive_control_plane_threads as fn(&mut Performance),
            ),
            (
                "config_invalid: performance.packet_shards_per_worker=257 exceeds the maximum of 256",
                excessive_packet_shards_per_worker as fn(&mut Performance),
            ),
        ];

        for (expected, mutate) in cases {
            let mut performance = valid_performance();
            mutate(&mut performance);
            if performance.worker_threads > 1 {
                performance.reuseport = true;
            }

            let err = RuntimeTransportPolicy::normalize(&performance, &[]).expect_err(expected);

            assert_eq!(err.to_string(), expected);
        }
    }

    fn zero_worker_threads(performance: &mut Performance) {
        performance.worker_threads = 0;
    }

    fn zero_control_plane_threads(performance: &mut Performance) {
        performance.control_plane_threads = 0;
    }

    fn zero_packet_shards_per_worker(performance: &mut Performance) {
        performance.packet_shards_per_worker = 0;
    }

    fn zero_packet_shard_queue_capacity(performance: &mut Performance) {
        performance.packet_shard_queue_capacity = 0;
    }

    fn zero_packet_shard_queue_max_bytes(performance: &mut Performance) {
        performance.packet_shard_queue_max_bytes = 0;
    }

    fn excessive_worker_threads(performance: &mut Performance) {
        performance.worker_threads = 1025;
    }

    fn excessive_control_plane_threads(performance: &mut Performance) {
        performance.control_plane_threads = 1025;
    }

    fn excessive_packet_shards_per_worker(performance: &mut Performance) {
        performance.packet_shards_per_worker = 257;
    }

    #[test]
    fn normalize_rejects_unknown_length_prebuffer_above_response_cap() {
        let performance = Performance {
            max_response_body_bytes: 1024,
            unknown_length_response_prebuffer_bytes: 1025,
            ..Performance::default()
        };

        let err = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect_err("normalization must fail");

        assert!(
            err.to_string().contains(
                "performance.unknown_length_response_prebuffer_bytes (1025) must be <= max_response_body_bytes (1024)"
            )
        );
    }

    #[test]
    fn normalize_rejects_request_body_cap_above_stream_flow_control() {
        let performance = Performance {
            quic_initial_max_stream_data: 4096,
            max_request_body_bytes: 4097,
            request_buffer_global_cap_bytes: 4097,
            ..Performance::default()
        };

        let err = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect_err("normalization must fail");

        assert!(
            err.to_string().contains(
                "performance.max_request_body_bytes (4097) must be <= quic_initial_max_stream_data (4096)"
            )
        );
    }

    #[test]
    fn normalize_rejects_request_buffer_cap_below_request_body_cap() {
        let performance = Performance {
            max_request_body_bytes: 8192,
            request_buffer_global_cap_bytes: 8191,
            quic_initial_max_stream_data: 8192,
            ..Performance::default()
        };

        let err = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect_err("normalization must fail");

        assert!(
            err.to_string().contains(
                "performance.request_buffer_global_cap_bytes (8191) must be >= max_request_body_bytes (8192)"
            )
        );
    }

    #[test]
    fn normalize_preserves_guardrail_values_when_limits_are_consistent() {
        let performance = Performance {
            worker_threads: 1,
            reuseport: false,
            quic_initial_max_data: 65_536,
            quic_initial_max_stream_data: 16_384,
            max_request_body_bytes: 16_384,
            request_buffer_global_cap_bytes: 20_000,
            max_response_body_bytes: 32_768,
            unknown_length_response_prebuffer_bytes: 8_192,
            ..Performance::default()
        };

        let policy = RuntimeTransportPolicy::normalize(&performance, &[])
            .expect("normalization must succeed");

        assert_eq!(policy.max_request_body_bytes, 16_384);
        assert_eq!(policy.request_buffer_global_cap_bytes, 20_000);
        assert_eq!(policy.max_response_body_bytes, 32_768);
        assert_eq!(policy.unknown_length_response_prebuffer_bytes, 8_192);
    }
}
