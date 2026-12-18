use criterion::{BenchmarkId, Criterion, black_box, criterion_group, criterion_main};
use impulse_edge::routing::{route::IndexedRoute, trie::RouteTrie};

struct LookupCase {
    trie: RouteTrie,
    upstream_methods: Vec<Option<String>>,
    hit: String,
    miss: String,
}

impl LookupCase {
    fn broad_prefixes() -> Self {
        let prefixes = ["/", "/api", "/api/v1", "/api/v1/items"];
        Self::from_prefixes(
            prefixes,
            "/api/v1/items/12345?include=details",
            "/api/v1/missing/resource",
        )
    }

    fn long_shared_prefixes() -> Self {
        let shared = "/shared/very/long/common/prefix/with/multiple/segments";
        let prefixes = (0..256)
            .map(|index| format!("{shared}/resource-{index:04}"))
            .collect::<Vec<_>>();
        let hit = format!("{shared}/resource-0128/item?id=42");
        let miss = format!("{shared}/resource-9999/item?id=42");
        Self::from_prefixes(prefixes, &hit, &miss)
    }

    fn high_fan_out() -> Self {
        let prefixes = (0..256)
            .map(|index| format!("/fanout/{index:04x}"))
            .collect::<Vec<_>>();
        Self::from_prefixes(prefixes, "/fanout/00ff/item", "/fanout/ffff/item")
    }

    fn from_prefixes(
        prefixes: impl IntoIterator<Item = impl AsRef<str>>,
        hit: &str,
        miss: &str,
    ) -> Self {
        let prefixes = prefixes.into_iter().collect::<Vec<_>>();
        let mut trie = RouteTrie::default();
        for (upstream_idx, prefix) in prefixes.iter().enumerate() {
            let prefix = prefix.as_ref();
            trie.insert(
                Some(prefix),
                IndexedRoute {
                    upstream_idx,
                    path_len: prefix.len(),
                    host_specific: false,
                    method_specific: false,
                    order: upstream_idx,
                },
            );
        }
        Self {
            trie,
            upstream_methods: vec![None; prefixes.len()],
            hit: hit.to_string(),
            miss: miss.to_string(),
        }
    }
}

fn benchmark_lookup(criterion: &mut Criterion) {
    let cases = [
        ("broad_prefixes", LookupCase::broad_prefixes()),
        ("long_shared_prefixes", LookupCase::long_shared_prefixes()),
        ("high_fan_out", LookupCase::high_fan_out()),
    ];
    let mut group = criterion.benchmark_group("trie_empty_node_lookup");

    for (shape, case) in &cases {
        for (outcome, path) in [("hit", &case.hit), ("miss", &case.miss)] {
            group.bench_function(
                BenchmarkId::new(format!("match_empty_nodes/{shape}"), outcome),
                |bencher| {
                    bencher.iter(|| {
                        black_box(
                            case.trie
                                .longest_prefix_with_reason_canonical_path_matching_empty_nodes(
                                    black_box(path),
                                    None,
                                    &case.upstream_methods,
                                ),
                        )
                    });
                },
            );
            group.bench_function(
                BenchmarkId::new(format!("skip_empty_nodes/{shape}"), outcome),
                |bencher| {
                    bencher.iter(|| {
                        black_box(case.trie.longest_prefix_with_reason_canonical_path(
                            black_box(path),
                            None,
                            &case.upstream_methods,
                        ))
                    });
                },
            );
        }
    }

    group.finish();
}

criterion_group!(trie_empty_node_lookup_benches, benchmark_lookup);
criterion_main!(trie_empty_node_lookup_benches);
