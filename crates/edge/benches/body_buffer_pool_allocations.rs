use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use impulse_edge::bench_support::RequestBodyChunkCase;

struct CountingAllocator;

static ACTIVE: AtomicBool = AtomicBool::new(false);
static ALLOCATIONS: AtomicUsize = AtomicUsize::new(0);
static BYTES: AtomicUsize = AtomicUsize::new(0);

unsafe impl GlobalAlloc for CountingAllocator {
    unsafe fn alloc(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc(layout) };
        record(layout.size());
        pointer
    }

    unsafe fn alloc_zeroed(&self, layout: Layout) -> *mut u8 {
        let pointer = unsafe { System.alloc_zeroed(layout) };
        record(layout.size());
        pointer
    }

    unsafe fn realloc(&self, pointer: *mut u8, layout: Layout, new_size: usize) -> *mut u8 {
        let result = unsafe { System.realloc(pointer, layout, new_size) };
        record(new_size);
        result
    }

    unsafe fn dealloc(&self, pointer: *mut u8, layout: Layout) {
        unsafe { System.dealloc(pointer, layout) };
    }
}

#[global_allocator]
static ALLOCATOR: CountingAllocator = CountingAllocator;

fn record(bytes: usize) {
    if ACTIVE.load(Ordering::Relaxed) {
        ALLOCATIONS.fetch_add(1, Ordering::Relaxed);
        BYTES.fetch_add(bytes, Ordering::Relaxed);
    }
}

fn report(name: &str, run: impl FnOnce()) {
    ALLOCATIONS.store(0, Ordering::Relaxed);
    BYTES.store(0, Ordering::Relaxed);
    ACTIVE.store(true, Ordering::Relaxed);
    run();
    ACTIVE.store(false, Ordering::Relaxed);
    println!(
        "{name}: allocations={} requested_bytes={}",
        ALLOCATIONS.load(Ordering::Relaxed),
        BYTES.load(Ordering::Relaxed)
    );
}

fn main() {
    for (name, body_bytes) in [
        ("small_1k", 1_024),
        ("max_chunk_16k", 16 * 1_024),
        ("large_256k", 256 * 1_024),
    ] {
        let mut cold_pool = RequestBodyChunkCase::new(body_bytes);
        report(&format!("hybrid_cold/{name}"), || {
            std::hint::black_box(cold_pool.copy_with_pool());
        });
        cold_pool.release_chunks();

        let mut cold_per_chunk = RequestBodyChunkCase::new(body_bytes);
        report(&format!("pool_per_chunk_cold/{name}"), || {
            std::hint::black_box(cold_per_chunk.copy_with_pool_per_chunk());
        });
        cold_per_chunk.release_chunks();

        let mut warm_pool = RequestBodyChunkCase::new(body_bytes);
        warm_pool.copy_with_pool();
        warm_pool.release_chunks();
        report(&format!("hybrid_warm/{name}"), || {
            std::hint::black_box(warm_pool.copy_with_pool());
        });
        warm_pool.release_chunks();

        let mut warm_per_chunk = RequestBodyChunkCase::new(body_bytes);
        warm_per_chunk.copy_with_pool_per_chunk();
        warm_per_chunk.release_chunks();
        report(&format!("pool_per_chunk_warm/{name}"), || {
            std::hint::black_box(warm_per_chunk.copy_with_pool_per_chunk());
        });
        warm_per_chunk.release_chunks();

        let mut direct = RequestBodyChunkCase::new(body_bytes);
        report(&format!("direct_allocation/{name}"), || {
            std::hint::black_box(direct.copy_directly());
        });
        direct.release_chunks();
    }
}
