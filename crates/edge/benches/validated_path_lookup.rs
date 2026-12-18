#[allow(dead_code)]
mod support;

use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use impulse_edge::bench_support::RequestValidationCase;
use support::RouteIndexFixture;

fn validation_and_route_lookup(criterion: &mut Criterion) {
    let fixture = RouteIndexFixture::new(10);
    let mut group = criterion.benchmark_group("validated_path_lookup");

    for (name, target) in [
        ("ordinary", "/routes/00000/resource"),
        ("query", "/routes/00000/resource?limit=20"),
        (
            "percent_encoded",
            "/routes/%30%30%30%30%30/resource?limit=20",
        ),
    ] {
        let case = RequestValidationCase::for_target(target);
        group.bench_function(BenchmarkId::new("recanonicalizing", name), |bencher| {
            bencher.iter(|| {
                black_box(case.validate_then_lookup_recanonicalizing(&fixture.index, None))
            });
        });
        group.bench_function(BenchmarkId::new("reuse_canonical_path", name), |bencher| {
            bencher.iter(|| {
                black_box(case.validate_then_lookup_reusing_canonical_path(&fixture.index, None))
            });
        });
    }

    group.finish();
}

criterion_group!(validated_path_lookup_benches, validation_and_route_lookup);
criterion_main!(validated_path_lookup_benches);
