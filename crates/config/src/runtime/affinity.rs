use std::sync::{Arc, OnceLock};

use super::{RuntimeDataPlaneTopology, http3_execution_units_per_worker};

static DATA_PLANE_CORE_IDS: OnceLock<Option<Arc<[usize]>>> = OnceLock::new();

#[derive(Clone, Debug)]
pub struct WorkerAffinity {
    effective_worker_slots: usize,
    core_ids: Option<Arc<[usize]>>,
}

impl WorkerAffinity {
    pub fn from_topology(
        topology: &RuntimeDataPlaneTopology,
        packet_shards_per_worker: usize,
    ) -> Self {
        let http3_execution_units =
            http3_execution_units_per_worker(packet_shards_per_worker.max(1));
        let effective_worker_slots = topology
            .http3_worker_count()
            .saturating_mul(http3_execution_units)
            .saturating_add(topology.pingora_worker_count());
        let core_ids = DATA_PLANE_CORE_IDS
            .get_or_init(|| {
                core_affinity::get_core_ids().map(|cores| {
                    cores
                        .into_iter()
                        .map(|core| core.id)
                        .collect::<Vec<_>>()
                        .into()
                })
            })
            .clone();

        Self {
            effective_worker_slots,
            core_ids,
        }
    }

    pub fn pin_worker_slot(&self, worker_slot: usize) {
        if worker_slot >= self.effective_worker_slots {
            log::warn!(
                "No CPU affinity assignment for worker slot {} outside effective topology with {} slots",
                worker_slot,
                self.effective_worker_slots,
            );
            return;
        }
        let Some(core_id) = self
            .core_ids
            .as_deref()
            .and_then(|core_ids| core_ids.get(worker_slot))
            .copied()
        else {
            log::warn!(
                "No CPU affinity available for effective worker slot {}",
                worker_slot,
            );
            return;
        };
        if !core_affinity::set_for_current(core_affinity::CoreId { id: core_id }) {
            log::warn!(
                "Failed to pin worker slot {} to core {}",
                worker_slot,
                core_id
            );
        }
    }
}
