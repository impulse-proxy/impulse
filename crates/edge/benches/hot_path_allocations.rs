use std::{
    alloc::{GlobalAlloc, Layout, System},
    sync::atomic::{AtomicBool, AtomicUsize, Ordering},
};

use impulse_edge::bench_support::{
    ActiveStreamPollCase, BenchmarkLbKeyCase, BenchmarkStreamProgressCase, RequestEnvelopeCase,
    RequestValidationCase, ResponseHeadersCase, StreamIdSnapshotCase, canonical_accept_encoding,
    connection_registry_round_trip, path_is_ambiguous, response_cache_key_bytes,
};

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
    report("request_path_is_ambiguous/common", || {
        std::hint::black_box(path_is_ambiguous("/api/items?limit=20"));
    });
    let validation = RequestValidationCase::common();
    report("validate_http_request_parts/common", || {
        std::hint::black_box(validation.validate());
    });
    let mut registry = connection_registry_round_trip();
    report("ConnectionRegistry/unchanged_round_trip", || {
        std::hint::black_box(registry());
    });
    for connection_count in [1_000, 10_000, 50_000] {
        for active_stream_count in [0, 1] {
            let case = ActiveStreamPollCase::new(connection_count, active_stream_count);
            report(
                &format!("has_active_streams/scan/{connection_count}/{active_stream_count}"),
                || {
                    std::hint::black_box(case.has_active_streams_by_scan());
                },
            );
            report(
                &format!("has_active_streams/count/{connection_count}/{active_stream_count}"),
                || {
                    std::hint::black_box(case.has_active_streams_by_count());
                },
            );
        }
    }
    for stream_count in [1, 10, 100] {
        let mut case = StreamIdSnapshotCase::new(stream_count);
        let mut production_case = BenchmarkStreamProgressCase::new(stream_count);
        report(
            &format!("advance_streams_non_blocking/allocate_no_io_pass/{stream_count}"),
            || {
                std::hint::black_box(case.allocating_progress_pass());
            },
        );
        report(
            &format!("advance_streams_non_blocking/reuse_no_io_pass/{stream_count}"),
            || {
                std::hint::black_box(case.reused_progress_pass());
            },
        );
        report(
            &format!("advance_streams_non_blocking/production_function/{stream_count}"),
            || {
                std::hint::black_box(
                    production_case
                        .advance()
                        .expect("production stream-progress allocation benchmark"),
                );
            },
        );
    }
    for header_count in [5, 30] {
        let case = ResponseHeadersCase::new(header_count, 8443);
        report(
            &format!("http3_response_headers/allocate/{header_count}"),
            || {
                std::hint::black_box(case.allocating_headers());
            },
        );
        report(
            &format!("http3_response_headers/precomputed_alt_svc/{header_count}"),
            || {
                std::hint::black_box(case.precomputed_alt_svc_headers());
            },
        );
    }
    #[cfg(feature = "response-compression")]
    {
        let compression = impulse_edge::bench_support::ResponseCompressionCase::new();
        report("response_processing/compression", || {
            std::hint::black_box(compression.evaluate());
        });
    }
    report("canonical_accept_encoding/weighted", || {
        std::hint::black_box(canonical_accept_encoding(Some(
            "gzip;q=0.8, br;q=1.0, identity;q=0",
        )));
    });
    report("response_cache/full_key", || {
        std::hint::black_box(response_cache_key_bytes());
    });
    let envelope = RequestEnvelopeCase::new();
    report("RequestEnvelope/from_dispatch_ready_state", || {
        std::hint::black_box(envelope.build());
    });
    let cookie = BenchmarkLbKeyCase::cookie();
    report("load_balancing_key/cookie", || {
        std::hint::black_box(cookie.extract());
    });
    let client_ip = BenchmarkLbKeyCase::client_ip();
    report("load_balancing_key/client_ip", || {
        std::hint::black_box(client_ip.extract());
    });
}
