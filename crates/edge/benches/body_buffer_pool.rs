use criterion::{BatchSize, BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use impulse_edge::bench_support::RequestBodyChunkCase;

fn benchmark_body_chunks(criterion: &mut Criterion) {
    let mut group = criterion.benchmark_group("body_buffer_pool/request_body_chunks");

    for (name, body_bytes) in [
        ("small_1k", 1_024),
        ("max_chunk_16k", 16 * 1_024),
        ("large_256k", 256 * 1_024),
    ] {
        let mut warm_pool = RequestBodyChunkCase::new(body_bytes);
        warm_pool.copy_with_pool();
        warm_pool.release_chunks();

        group.bench_function(BenchmarkId::new("hybrid_warm", name), |bencher| {
            bencher.iter(|| black_box(warm_pool.copy_with_pool()));
        });

        let mut per_chunk_pool = RequestBodyChunkCase::new(body_bytes);
        per_chunk_pool.copy_with_pool_per_chunk();
        per_chunk_pool.release_chunks();
        group.bench_function(BenchmarkId::new("pool_per_chunk_warm", name), |bencher| {
            bencher.iter(|| black_box(per_chunk_pool.copy_with_pool_per_chunk()));
        });

        group.bench_function(BenchmarkId::new("direct_allocation", name), |bencher| {
            let mut direct = RequestBodyChunkCase::new(body_bytes);
            bencher.iter(|| black_box(direct.copy_directly()));
        });

        group.bench_function(BenchmarkId::new("direct_cold", name), |bencher| {
            bencher.iter_batched(
                || RequestBodyChunkCase::new(body_bytes),
                |mut direct| black_box(direct.copy_directly()),
                BatchSize::SmallInput,
            );
        });

        group.bench_function(BenchmarkId::new("hybrid_cold", name), |bencher| {
            bencher.iter_batched(
                || RequestBodyChunkCase::new(body_bytes),
                |mut cold_pool| black_box(cold_pool.copy_with_pool()),
                BatchSize::SmallInput,
            );
        });
        group.bench_function(BenchmarkId::new("pool_per_chunk_cold", name), |bencher| {
            bencher.iter_batched(
                || RequestBodyChunkCase::new(body_bytes),
                |mut cold_pool| black_box(cold_pool.copy_with_pool_per_chunk()),
                BatchSize::SmallInput,
            );
        });
    }

    group.finish();
}

criterion_group!(body_buffer_pool_benches, benchmark_body_chunks);
criterion_main!(body_buffer_pool_benches);
