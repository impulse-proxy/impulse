use crate::routing::{
    decision::RouteDecisionReason, matcher::best_matching_route_with_reason, route::IndexedRoute,
    util::canonical_uri_path,
};

#[derive(Default)]
pub struct TrieNode {
    pub routes: Vec<IndexedRoute>,
    children: Vec<TrieEdge>,
}

#[derive(Default)]
struct TrieEdge {
    byte: u8,
    node: Box<TrieNode>,
}

#[derive(Default)]
pub struct RouteTrie {
    root: TrieNode,
}

impl TrieNode {
    fn update_route(&mut self, candidate: IndexedRoute) {
        if let Some(existing) = self
            .routes
            .iter_mut()
            .find(|route| route.upstream_idx == candidate.upstream_idx)
        {
            *existing = candidate;
            return;
        }
        self.routes.push(candidate);
    }

    #[inline(always)]
    fn child(&self, byte: u8) -> Option<&TrieNode> {
        match self.children.binary_search_by_key(&byte, |edge| edge.byte) {
            Ok(idx) => Some(self.children[idx].node.as_ref()),
            Err(_) => None,
        }
    }

    #[inline(always)]
    fn child_or_insert(&mut self, byte: u8) -> &mut TrieNode {
        match self.children.binary_search_by_key(&byte, |edge| edge.byte) {
            Ok(idx) => self.children[idx].node.as_mut(),
            Err(idx) => {
                self.children.insert(
                    idx,
                    TrieEdge {
                        byte,
                        node: Box::<TrieNode>::default(),
                    },
                );
                self.children[idx].node.as_mut()
            }
        }
    }
}

impl RouteTrie {
    pub fn insert(&mut self, prefix: Option<&str>, route: IndexedRoute) {
        let prefix = prefix.unwrap_or("");
        let mut node = &mut self.root;

        if prefix.is_empty() {
            node.update_route(route);
            return;
        }

        for byte in prefix.as_bytes() {
            node = node.child_or_insert(*byte);
        }

        node.update_route(route);
    }

    pub fn longest_prefix(
        &self,
        path: &str,
        method: Option<&str>,
        upstream_methods: &[Option<String>],
    ) -> Option<IndexedRoute> {
        self.longest_prefix_with_reason(path, method, upstream_methods)
            .map(|(route, _)| route)
    }

    pub fn longest_prefix_with_reason(
        &self,
        path_and_query: &str,
        method: Option<&str>,
        upstream_methods: &[Option<String>],
    ) -> Option<(IndexedRoute, Option<RouteDecisionReason>)> {
        let path = canonical_uri_path(path_and_query);
        self.longest_prefix_with_reason_canonical_path(&path, method, upstream_methods)
    }

    /// Looks up a path that has already been canonicalized and stripped of its query.
    pub fn longest_prefix_with_reason_canonical_path(
        &self,
        path: &str,
        method: Option<&str>,
        upstream_methods: &[Option<String>],
    ) -> Option<(IndexedRoute, Option<RouteDecisionReason>)> {
        self.longest_prefix_with_reason_canonical_path_impl::<true>(path, method, upstream_methods)
    }

    /// Reference lookup that evaluates the matcher at every reached node,
    /// including nodes without route candidates. Used by benchmarks.
    #[cfg(any(test, feature = "bench-support"))]
    pub fn longest_prefix_with_reason_canonical_path_matching_empty_nodes(
        &self,
        path: &str,
        method: Option<&str>,
        upstream_methods: &[Option<String>],
    ) -> Option<(IndexedRoute, Option<RouteDecisionReason>)> {
        self.longest_prefix_with_reason_canonical_path_impl::<false>(path, method, upstream_methods)
    }

    fn longest_prefix_with_reason_canonical_path_impl<const SKIP_EMPTY_NODES: bool>(
        &self,
        path: &str,
        method: Option<&str>,
        upstream_methods: &[Option<String>],
    ) -> Option<(IndexedRoute, Option<RouteDecisionReason>)> {
        let mut node = &self.root;
        let mut best = None;
        if !SKIP_EMPTY_NODES || !node.routes.is_empty() {
            best =
                best_matching_route_with_reason(&node.routes, path, method, upstream_methods, best);
        }

        for byte in path.as_bytes() {
            let Some(next) = node.child(*byte) else {
                break;
            };
            node = next;
            if !SKIP_EMPTY_NODES || !node.routes.is_empty() {
                best = best_matching_route_with_reason(
                    &node.routes,
                    path,
                    method,
                    upstream_methods,
                    best,
                );
            }
        }

        best
    }
}

#[cfg(test)]
mod tests {
    use crate::routing::{decision::RouteDecisionReason, route::IndexedRoute, trie::RouteTrie};

    fn route(upstream_idx: usize, path_len: usize) -> IndexedRoute {
        IndexedRoute {
            upstream_idx,
            path_len,
            host_specific: false,
            method_specific: false,
            order: upstream_idx,
        }
    }

    #[test]
    fn longest_prefix_returns_none_when_trie_is_empty() {
        let trie = RouteTrie::default();
        let upstream_methods = Vec::new();

        assert_eq!(trie.longest_prefix("/api", None, &upstream_methods), None);
        assert_eq!(
            trie.longest_prefix_with_reason("/api", None, &upstream_methods),
            None
        );
    }

    #[test]
    fn longest_prefix_prefers_longest_overlapping_prefix() {
        let mut trie = RouteTrie::default();
        let upstream_methods = vec![None, None];
        trie.insert(Some("/api"), route(0, "/api".len()));
        trie.insert(Some("/api/v1"), route(1, "/api/v1".len()));

        assert_eq!(
            trie.longest_prefix("/api/v1/users", None, &upstream_methods),
            Some(route(1, "/api/v1".len()))
        );
    }

    #[test]
    fn longest_prefix_uses_root_fallback_when_no_child_matches() {
        let mut trie = RouteTrie::default();
        let upstream_methods = vec![None];
        trie.insert(None, route(0, 0));

        assert_eq!(
            trie.longest_prefix("/unmatched", None, &upstream_methods),
            Some(route(0, 0))
        );
    }

    #[test]
    fn longest_prefix_matches_path_before_query() {
        let mut trie = RouteTrie::default();
        let upstream_methods = vec![None, None];
        trie.insert(None, route(0, 0));
        trie.insert(Some("/admin"), route(1, "/admin".len()));

        for request_target in ["/admin", "/admin?x=1", "/admin?", "/admin/sub?x=1"] {
            assert_eq!(
                trie.longest_prefix(request_target, None, &upstream_methods),
                Some(route(1, "/admin".len())),
                "request target: {request_target}"
            );
        }
    }

    #[test]
    fn longest_prefix_with_reason_reports_longer_prefix_preference() {
        let mut trie = RouteTrie::default();
        let upstream_methods = vec![None, None];
        trie.insert(None, route(0, 0));
        trie.insert(Some("/api"), route(1, "/api".len()));

        assert_eq!(
            trie.longest_prefix_with_reason("/api/users", None, &upstream_methods),
            Some((
                route(1, "/api".len()),
                Some(RouteDecisionReason::HostPathLongerOrEqual)
            ))
        );
    }

    #[test]
    fn skipping_empty_nodes_preserves_route_and_reason() {
        let mut trie = RouteTrie::default();
        let upstream_methods = vec![None, Some("POST".to_string()), None];
        trie.insert(None, route(0, 0));
        let prefix = "/shared/long/prefix/admin";
        trie.insert(Some(prefix), route(1, prefix.len()));
        trie.insert(Some(prefix), route(2, prefix.len()));

        for (path, method) in [
            ("/shared/long/prefix/admin/child", Some("POST")),
            ("/shared/long/prefix/missing", Some("GET")),
            ("/unmatched/deep/path", None),
        ] {
            assert_eq!(
                trie.longest_prefix_with_reason_canonical_path(path, method, &upstream_methods),
                trie.longest_prefix_with_reason_canonical_path_matching_empty_nodes(
                    path,
                    method,
                    &upstream_methods,
                ),
                "path: {path}, method: {method:?}"
            );
        }
    }
}
