use std::{
    collections::HashMap,
    sync::{
        Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
};

use impulse_contracts::{RetryPolicyDenialReason, RouteId};

#[derive(Default)]
struct RouteStats {
    primary: u64,
    retries: u64,
}

pub struct RetryBudget {
    enabled: bool,
    global_ratio_percent: u8,
    per_route_ratio_percent: HashMap<RouteId, u8>,
    global_primary: AtomicU64,
    global_retries: AtomicU64,
    route_stats: Box<[Mutex<RouteStats>]>,
}

impl RetryBudget {
    pub fn new(
        enabled: bool,
        global_ratio_percent: u8,
        per_route_ratio_percent: HashMap<RouteId, u8>,
        route_count: usize,
    ) -> Self {
        Self {
            enabled,
            global_ratio_percent,
            per_route_ratio_percent,
            global_primary: AtomicU64::new(0),
            global_retries: AtomicU64::new(0),
            route_stats: (0..route_count)
                .map(|_| Mutex::new(RouteStats::default()))
                .collect::<Vec<_>>()
                .into_boxed_slice(),
        }
    }

    pub fn mark_primary(&self, route: RouteId) {
        self.global_primary.fetch_add(1, Ordering::Relaxed);
        if let Some(mut stats) = self.lock_route_stats(route) {
            stats.primary = stats.primary.saturating_add(1);
        }
    }

    pub fn allow_retry(&self, route: RouteId) -> Result<(), RetryPolicyDenialReason> {
        if !self.enabled {
            return Ok(());
        }

        let route_ratio = self
            .per_route_ratio_percent
            .get(&route)
            .copied()
            .unwrap_or(self.global_ratio_percent);

        let primary = self.global_primary.load(Ordering::Relaxed);
        let global_limit = ((primary * self.global_ratio_percent as u64) / 100).saturating_add(1);
        if self
            .global_retries
            .try_update(Ordering::Relaxed, Ordering::Relaxed, |retries| {
                (retries < global_limit).then_some(retries + 1)
            })
            .is_err()
        {
            return Err(RetryPolicyDenialReason::BudgetDenied);
        }

        let mut route_allowed = true;
        if let Some(mut stats) = self.lock_route_stats(route) {
            let route_limit = ((stats.primary * route_ratio as u64) / 100).saturating_add(1);
            if stats.retries >= route_limit {
                route_allowed = false;
            } else {
                stats.retries = stats.retries.saturating_add(1);
            }
        } else {
            route_allowed = false;
        }
        if !route_allowed {
            self.global_retries.fetch_sub(1, Ordering::Relaxed);
            return Err(RetryPolicyDenialReason::BudgetDenied);
        }

        Ok(())
    }

    fn lock_route_stats(&self, route: RouteId) -> Option<MutexGuard<'_, RouteStats>> {
        let stats = self.route_stats.get(route.get() as usize)?;
        Some(match stats.lock() {
            Ok(stats) => stats,
            Err(poisoned) => {
                stats.clear_poison();
                poisoned.into_inner()
            }
        })
    }
}

#[cfg(test)]
mod tests {
    use std::{
        collections::HashMap,
        sync::{Arc, Barrier, atomic::Ordering},
        thread,
    };

    use impulse_contracts::{RetryPolicyDenialReason, RouteId};

    use super::RetryBudget;

    fn route_stats(budget: &RetryBudget, route: RouteId) -> (u64, u64) {
        let stats = budget.route_stats[route.get() as usize]
            .lock()
            .expect("route stats");
        (stats.primary, stats.retries)
    }

    #[test]
    fn allow_retry_denial_does_not_consume_retry_budget_counters() {
        let budget = RetryBudget::new(true, 100, HashMap::new(), 1);
        let api = RouteId::new(0);

        assert_eq!(budget.allow_retry(api), Ok(()));
        assert_eq!(
            budget.allow_retry(api),
            Err(RetryPolicyDenialReason::BudgetDenied)
        );
        assert_eq!(
            budget
                .global_primary
                .load(std::sync::atomic::Ordering::Relaxed),
            0
        );
        assert_eq!(
            budget
                .global_retries
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(route_stats(&budget, api), (0, 1));

        budget.mark_primary(api);
        assert_eq!(budget.allow_retry(api), Ok(()));
        assert_eq!(
            budget.allow_retry(api),
            Err(RetryPolicyDenialReason::BudgetDenied)
        );
        assert_eq!(
            budget
                .global_primary
                .load(std::sync::atomic::Ordering::Relaxed),
            1
        );
        assert_eq!(
            budget
                .global_retries
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(route_stats(&budget, api), (1, 2));
    }

    #[test]
    fn route_specific_budget_denial_leaves_other_routes_retryable() {
        let api = RouteId::new(0);
        let other = RouteId::new(1);
        let budget = RetryBudget::new(true, 100, HashMap::from([(api, 0), (other, 100)]), 2);
        budget.mark_primary(api);
        budget.mark_primary(other);

        assert_eq!(budget.allow_retry(api), Ok(()));
        assert_eq!(
            budget.allow_retry(api),
            Err(RetryPolicyDenialReason::BudgetDenied)
        );
        assert_eq!(budget.allow_retry(other), Ok(()));
        assert_eq!(
            budget
                .global_retries
                .load(std::sync::atomic::Ordering::Relaxed),
            2
        );
        assert_eq!(route_stats(&budget, api), (1, 1));
        assert_eq!(route_stats(&budget, other), (1, 1));
    }

    #[test]
    fn route_override_does_not_reduce_global_retry_budget() {
        let strict = RouteId::new(0);
        let other = RouteId::new(1);
        let budget = RetryBudget::new(true, 100, HashMap::from([(strict, 0)]), 2);
        budget.mark_primary(strict);
        budget.mark_primary(other);

        assert_eq!(budget.allow_retry(other), Ok(()));
        assert_eq!(budget.allow_retry(strict), Ok(()));
        assert_eq!(
            budget.allow_retry(strict),
            Err(RetryPolicyDenialReason::BudgetDenied)
        );
    }

    #[test]
    fn concurrent_attempts_do_not_overshoot_global_retry_budget() {
        const ATTEMPTS: usize = 64;

        let budget = Arc::new(RetryBudget::new(true, 0, HashMap::new(), ATTEMPTS));
        let barrier = Arc::new(Barrier::new(ATTEMPTS));
        let handles = (0..ATTEMPTS)
            .map(|attempt| {
                let budget = Arc::clone(&budget);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    budget.allow_retry(RouteId::new(
                        u32::try_from(attempt).expect("test route identity"),
                    ))
                })
            })
            .collect::<Vec<_>>();

        let admitted = handles
            .into_iter()
            .map(|handle| handle.join().expect("retry attempt thread").is_ok())
            .filter(|admitted| *admitted)
            .count();

        assert_eq!(admitted, 1);
        assert_eq!(budget.global_retries.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn concurrent_route_denials_roll_back_global_retry_reservations() {
        const ATTEMPTS: usize = 64;
        let route = RouteId::new(0);
        let budget = Arc::new(RetryBudget::new(true, 100, HashMap::from([(route, 0)]), 1));
        for _ in 0..100 {
            budget.mark_primary(route);
        }

        let barrier = Arc::new(Barrier::new(ATTEMPTS));
        let handles = (0..ATTEMPTS)
            .map(|_| {
                let budget = Arc::clone(&budget);
                let barrier = Arc::clone(&barrier);
                thread::spawn(move || {
                    barrier.wait();
                    budget.allow_retry(route)
                })
            })
            .collect::<Vec<_>>();
        let admitted = handles
            .into_iter()
            .map(|handle| handle.join().expect("retry attempt thread").is_ok())
            .filter(|admitted| *admitted)
            .count();

        assert_eq!(admitted, 1);
        assert_eq!(budget.global_retries.load(Ordering::Relaxed), 1);
        assert_eq!(route_stats(&budget, route), (100, 1));
    }

    #[test]
    fn poisoned_route_stats_lock_does_not_disable_route_budget() {
        let strict = RouteId::new(0);
        let budget = Arc::new(RetryBudget::new(true, 100, HashMap::from([(strict, 0)]), 1));
        let poisoner = Arc::clone(&budget);

        assert!(
            thread::spawn(move || {
                let _stats = poisoner.route_stats[0].lock().expect("route stats");
                panic!("poison route stats");
            })
            .join()
            .is_err()
        );

        budget.mark_primary(strict);
        assert_eq!(budget.allow_retry(strict), Ok(()));
        assert_eq!(
            budget.allow_retry(strict),
            Err(RetryPolicyDenialReason::BudgetDenied)
        );
        assert_eq!(route_stats(&budget, strict), (1, 1));
    }
}
