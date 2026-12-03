use std::sync::{
    Arc,
    atomic::{AtomicBool, Ordering},
};

/// Request-scoped ownership for exactly-once completion recording.
#[derive(Clone, Debug, Default)]
pub(crate) struct RequestCompletion {
    completed: Arc<AtomicBool>,
}

impl RequestCompletion {
    pub(crate) fn complete(&self) -> bool {
        self.complete_with(|| ()).is_some()
    }

    pub(crate) fn complete_with<T>(&self, record: impl FnOnce() -> T) -> Option<T> {
        self.completed
            .compare_exchange(false, true, Ordering::AcqRel, Ordering::Acquire)
            .ok()
            .map(|_| record())
    }

    #[cfg(test)]
    pub(crate) fn is_complete(&self) -> bool {
        self.completed.load(Ordering::Acquire)
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicUsize, Ordering};

    use super::RequestCompletion;

    #[test]
    fn terminal_recording_runs_once_across_clones() {
        let completion = RequestCompletion::default();
        let second_owner = completion.clone();
        let records = AtomicUsize::new(0);

        assert_eq!(
            completion.complete_with(|| records.fetch_add(1, Ordering::Relaxed)),
            Some(0)
        );
        assert_eq!(
            second_owner.complete_with(|| records.fetch_add(1, Ordering::Relaxed)),
            None
        );
        assert_eq!(records.load(Ordering::Relaxed), 1);
    }
}
