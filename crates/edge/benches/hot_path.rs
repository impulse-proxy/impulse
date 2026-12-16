use criterion::{BatchSize, BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use impulse_edge::bench_support::{
    ActiveStreamPollCase, BenchmarkLbKeyCase, BenchmarkStreamProgressCase, RequestEnvelopeCase,
    RequestValidationCase, StreamIdSnapshotCase, canonical_accept_encoding,
    connection_registry_round_trip, path_is_ambiguous, response_cache_key_bytes,
};

fn request_validation(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("hot_path/request_validation");
    for (name, path) in [
        ("common", "/api/items?limit=20"),
        ("canonical_escape", "/api/%69tems?limit=20"),
        ("ambiguous", "/api/../admin"),
    ] {
        group.bench_function(
            BenchmarkId::new("request_path_is_ambiguous", name),
            |bencher| {
                bencher.iter(|| black_box(path_is_ambiguous(black_box(path))));
            },
        );
    }

    for (name, case) in [
        ("common", RequestValidationCase::common()),
        (
            "canonical_escape",
            RequestValidationCase::canonical_escape(),
        ),
    ] {
        group.bench_function(
            BenchmarkId::new("validate_http_request_parts", name),
            |bencher| {
                bencher.iter(|| black_box(case.validate()));
            },
        );
    }
    group.finish();

    criterion.bench_function("hot_path/response_cache/full_key", |bencher| {
        bencher.iter(|| black_box(response_cache_key_bytes()));
    });
}

fn connection_registry(criterion: &mut Criterion) {
    let mut round_trip = connection_registry_round_trip();
    criterion.bench_function(
        "hot_path/connection_registry/unchanged_round_trip",
        |bencher| {
            bencher.iter(|| black_box(round_trip()));
        },
    );
}

fn active_stream_poll(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("hot_path/poll_timeout_active_streams");
    for connection_count in [1, 10, 1_000, 10_000, 50_000] {
        for active_stream_count in [0, 1] {
            let case = ActiveStreamPollCase::new(connection_count, active_stream_count);
            let scenario = format!("connections={connection_count}/active={active_stream_count}");
            group.bench_function(BenchmarkId::new("scan", &scenario), |bencher| {
                bencher.iter(|| black_box(case.has_active_streams_by_scan()));
            });
            group.bench_function(BenchmarkId::new("count", &scenario), |bencher| {
                bencher.iter(|| black_box(case.has_active_streams_by_count()));
            });
        }
    }
    group.finish();
}

fn stream_id_snapshot(criterion: &mut Criterion) {
    let mut group =
        criterion.benchmark_group("hot_path/stream_progress/advance_streams_non_blocking");
    for stream_count in [1, 10, 100] {
        let mut case = StreamIdSnapshotCase::new(stream_count);
        let mut production_case = BenchmarkStreamProgressCase::new(stream_count);
        group.bench_function(
            BenchmarkId::new("allocate_no_io_pass", stream_count),
            |bencher| {
                bencher.iter(|| black_box(case.allocating_progress_pass()));
            },
        );
        group.bench_function(
            BenchmarkId::new("reuse_no_io_pass", stream_count),
            |bencher| {
                bencher.iter(|| black_box(case.reused_progress_pass()));
            },
        );
        group.bench_function(
            BenchmarkId::new("production_function", stream_count),
            |bencher| {
                bencher.iter(|| {
                    black_box(
                        production_case
                            .advance()
                            .expect("production stream-progress benchmark"),
                    );
                });
            },
        );
    }
    group.finish();
}

#[cfg(feature = "response-compression")]
fn response_processing(criterion: &mut Criterion) {
    let case = impulse_edge::bench_support::ResponseCompressionCase::new();
    criterion.bench_function("hot_path/response_processing/compression", |bencher| {
        bencher.iter(|| black_box(case.evaluate()));
    });
}

#[cfg(not(feature = "response-compression"))]
fn response_processing(_: &mut Criterion) {}

fn response_cache_key(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("hot_path/response_cache/canonical_accept_encoding");
    for (name, value) in [
        ("common", Some("gzip, br")),
        ("weighted", Some("gzip;q=0.8, br;q=1.0, identity;q=0")),
        ("absent", None),
    ] {
        group.bench_function(name, |bencher| {
            bencher.iter(|| black_box(canonical_accept_encoding(black_box(value))));
        });
    }
    group.finish();
}

fn request_envelope(criterion: &mut Criterion) {
    criterion.bench_function(
        "hot_path/request_envelope/from_dispatch_ready_state",
        |bencher| {
            bencher.iter_batched(
                RequestEnvelopeCase::new,
                |case| black_box(case.build()),
                BatchSize::SmallInput,
            );
        },
    );
}

fn load_balancing_key(criterion: &mut Criterion) {
    let cases = [
        ("default", BenchmarkLbKeyCase::default_key()),
        ("cookie", BenchmarkLbKeyCase::cookie()),
        ("client_ip", BenchmarkLbKeyCase::client_ip()),
    ];
    let mut group = criterion.benchmark_group("hot_path/load_balancing/key_extraction");
    for (name, case) in cases {
        group.bench_function(name, |bencher| {
            bencher.iter(|| black_box(case.extract()));
        });
    }
    group.finish();
}

criterion_group!(
    hot_path_benches,
    request_validation,
    connection_registry,
    active_stream_poll,
    stream_id_snapshot,
    response_processing,
    response_cache_key,
    request_envelope,
    load_balancing_key,
);
criterion_main!(hot_path_benches);
