pub use impulse_contracts::HealthFailureReason;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum HealthTransition {
    /// Active health checking restored a backend.
    BecameHealthy,
    /// Active health checking disabled a backend.
    BecameUnhealthy,
    /// Passive failures reached the threshold and started cooldown.
    EnteredCooldown,
    /// Passive cooldown elapsed and bounded probes may be admitted.
    BecameProbeEligible,
    /// A probe succeeded, but the recovery threshold is not yet met.
    ProbeSucceeded,
    /// Passive probes reached the recovery threshold.
    Recovered,
    /// A probe failed and restarted cooldown.
    ProbeReejected,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PassiveHealthTransition {
    pub backend_index: usize,
    pub transition: HealthTransition,
}
