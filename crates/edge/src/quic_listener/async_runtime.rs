use std::{
    future::Future,
    sync::{
        OnceLock,
        atomic::{AtomicUsize, Ordering},
    },
};

use log::warn;
use tokio::runtime::Handle;

pub(crate) fn configure_async_runtime(worker_threads: usize, pin_http3_workers: bool) {
    let threads = worker_threads.max(1);
    if FALLBACK_RT.get().is_some() {
        warn!(
            "async runtime already initialized; ignoring new worker_threads={}",
            threads
        );
        return;
    }
    FALLBACK_RT_THREADS.store(threads, Ordering::Relaxed);
    if pin_http3_workers {
        prewarm_fallback_runtime();
    }
}

fn prewarm_fallback_runtime() {
    let Some(runtime) = fallback_runtime() else {
        return;
    };
    let _ = runtime.block_on(runtime.spawn(async {}));
}

pub(crate) fn install_control_plane_runtime(handle: Handle) {
    if CONTROL_PLANE_RT.set(handle).is_err() {
        warn!("control-plane runtime already installed; ignoring replacement");
    }
}

pub(in crate::quic_listener) fn control_plane_runtime_handle() -> Option<Handle> {
    CONTROL_PLANE_RT
        .get()
        .cloned()
        .or_else(|| Handle::try_current().ok())
        .or_else(|| fallback_runtime().map(|rt| rt.handle().clone()))
}

pub(in crate::quic_listener) fn runtime_handle() -> Option<Handle> {
    if let Ok(handle) = Handle::try_current() {
        return Some(handle);
    }
    fallback_runtime().map(|rt| rt.handle().clone())
}

pub(in crate::quic_listener) fn spawn_async_task<F>(fut: F, _task_name: &str) -> bool
where
    F: Future + Send + 'static,
    F::Output: Send + 'static,
{
    if let Some(handle) = runtime_handle() {
        handle.spawn(fut);
        true
    } else {
        false
    }
}

fn fallback_runtime() -> Option<&'static tokio::runtime::Runtime> {
    FALLBACK_RT
        .get_or_init(|| {
            tokio::runtime::Builder::new_multi_thread()
                .enable_all()
                .worker_threads(FALLBACK_RT_THREADS.load(Ordering::Relaxed))
                .thread_name("impulse-edge-fallback-rt")
                .build()
                .ok()
        })
        .as_ref()
}

static FALLBACK_RT: OnceLock<Option<tokio::runtime::Runtime>> = OnceLock::new();
static FALLBACK_RT_THREADS: AtomicUsize = AtomicUsize::new(2);
static CONTROL_PLANE_RT: OnceLock<Handle> = OnceLock::new();

#[cfg(test)]
mod tests {
    use super::{FALLBACK_RT, configure_async_runtime};

    #[test]
    fn pinning_prewarms_fallback_runtime_before_data_plane_workers_start() {
        configure_async_runtime(2, true);
        assert!(FALLBACK_RT.get().is_some());
    }
}
