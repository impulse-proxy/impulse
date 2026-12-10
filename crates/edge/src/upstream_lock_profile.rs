use std::sync::RwLock;
#[cfg(not(feature = "upstream-lock-profile"))]
use std::sync::RwLockWriteGuard;

#[derive(Clone, Copy)]
pub(crate) enum AccountingSite {
    Http3,
    Pingora,
}

#[cfg(not(feature = "upstream-lock-profile"))]
#[inline]
pub(crate) fn accounting_write<T>(
    lock: &RwLock<T>,
    _site: AccountingSite,
) -> Option<RwLockWriteGuard<'_, T>> {
    lock.write().ok()
}

#[cfg(feature = "upstream-lock-profile")]
mod profile {
    use std::{
        cell::Cell,
        ops::{Deref, DerefMut},
        sync::{
            RwLock, RwLockWriteGuard,
            atomic::{AtomicU64, Ordering},
        },
        time::{Duration, Instant},
    };

    use super::AccountingSite;

    const SAMPLE_EVERY: u64 = 64;
    const LOG_EVERY: u64 = 256;

    thread_local! {
        static SAMPLE_TICK: Cell<u64> = const { Cell::new(0) };
    }

    struct Stats {
        samples: AtomicU64,
        wait_ns: AtomicU64,
        max_wait_ns: AtomicU64,
        hold_ns: AtomicU64,
        max_hold_ns: AtomicU64,
    }

    impl Stats {
        const fn new() -> Self {
            Self {
                samples: AtomicU64::new(0),
                wait_ns: AtomicU64::new(0),
                max_wait_ns: AtomicU64::new(0),
                hold_ns: AtomicU64::new(0),
                max_hold_ns: AtomicU64::new(0),
            }
        }
    }

    static HTTP3_STATS: Stats = Stats::new();
    static PINGORA_STATS: Stats = Stats::new();

    fn stats(site: AccountingSite) -> &'static Stats {
        match site {
            AccountingSite::Http3 => &HTTP3_STATS,
            AccountingSite::Pingora => &PINGORA_STATS,
        }
    }

    fn sample_this_lock() -> bool {
        SAMPLE_TICK.with(|tick| {
            let next = tick.get().wrapping_add(1);
            tick.set(next);
            next % SAMPLE_EVERY == 0
        })
    }

    fn nanos(duration: Duration) -> u64 {
        duration.as_nanos().min(u64::MAX as u128) as u64
    }

    fn record(site: AccountingSite, wait: Duration, hold: Duration) {
        let stats = stats(site);
        let wait_ns = nanos(wait);
        let hold_ns = nanos(hold);
        let samples = stats.samples.fetch_add(1, Ordering::Relaxed) + 1;
        stats.wait_ns.fetch_add(wait_ns, Ordering::Relaxed);
        stats.max_wait_ns.fetch_max(wait_ns, Ordering::Relaxed);
        stats.hold_ns.fetch_add(hold_ns, Ordering::Relaxed);
        stats.max_hold_ns.fetch_max(hold_ns, Ordering::Relaxed);

        if samples % LOG_EVERY == 0 {
            let label = match site {
                AccountingSite::Http3 => "http3",
                AccountingSite::Pingora => "pingora",
            };
            log::info!(
                target: "upstream_lock_profile",
                "upstream_lock_profile site={} sample_rate=1/{} samples={} wait_avg_ns={} wait_max_ns={} hold_avg_ns={} hold_max_ns={}",
                label,
                SAMPLE_EVERY,
                samples,
                stats.wait_ns.load(Ordering::Relaxed) / samples,
                stats.max_wait_ns.load(Ordering::Relaxed),
                stats.hold_ns.load(Ordering::Relaxed) / samples,
                stats.max_hold_ns.load(Ordering::Relaxed),
            );
        }
    }

    pub(crate) struct ProfiledWriteGuard<'a, T> {
        guard: Option<RwLockWriteGuard<'a, T>>,
        site: AccountingSite,
        wait: Option<Duration>,
        acquired_at: Option<Instant>,
    }

    impl<T> Deref for ProfiledWriteGuard<'_, T> {
        type Target = T;

        fn deref(&self) -> &Self::Target {
            self.guard.as_deref().expect("profiled write guard")
        }
    }

    impl<T> DerefMut for ProfiledWriteGuard<'_, T> {
        fn deref_mut(&mut self) -> &mut Self::Target {
            self.guard.as_deref_mut().expect("profiled write guard")
        }
    }

    impl<T> Drop for ProfiledWriteGuard<'_, T> {
        fn drop(&mut self) {
            let sample = self
                .wait
                .zip(self.acquired_at.map(|acquired_at| acquired_at.elapsed()));
            drop(self.guard.take());
            if let Some((wait, hold)) = sample {
                record(self.site, wait, hold);
            }
        }
    }

    pub(super) fn accounting_write<T>(
        lock: &RwLock<T>,
        site: AccountingSite,
    ) -> Option<ProfiledWriteGuard<'_, T>> {
        let sampled = sample_this_lock();
        let wait_started = sampled.then(Instant::now);
        let guard = lock.write().ok()?;
        let acquired_at = sampled.then(Instant::now);
        let wait = wait_started
            .zip(acquired_at)
            .map(|(start, end)| end - start);
        Some(ProfiledWriteGuard {
            guard: Some(guard),
            site,
            wait,
            acquired_at,
        })
    }
}

#[cfg(feature = "upstream-lock-profile")]
#[inline]
pub(crate) fn accounting_write<T>(
    lock: &RwLock<T>,
    site: AccountingSite,
) -> Option<profile::ProfiledWriteGuard<'_, T>> {
    profile::accounting_write(lock, site)
}
