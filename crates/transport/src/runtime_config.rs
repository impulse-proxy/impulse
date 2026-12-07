use std::{
    collections::HashMap,
    net::SocketAddr,
    sync::{Arc, RwLock},
};

#[derive(Clone, Default)]
pub struct SharedDnsResolver {
    cache: Arc<RwLock<HashMap<String, Vec<SocketAddr>>>>,
}

impl SharedDnsResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn set_host_addrs<I>(&self, host: &str, addrs: I)
    where
        I: IntoIterator<Item = SocketAddr>,
    {
        let host = normalize_dns_cache_host(host);
        let addrs = canonicalize_socket_addrs(addrs);
        if let Ok(mut cache) = self.cache.write() {
            if addrs.is_empty() {
                cache.remove(&host);
            } else {
                cache.insert(host, addrs);
            }
        }
    }

    pub fn cached_addrs(&self, host: &str) -> Option<Vec<SocketAddr>> {
        self.cache
            .read()
            .ok()
            .and_then(|cache| cache.get(&normalize_dns_cache_host(host)).cloned())
    }

    pub fn cached_first_addr_normalized(&self, host: &str) -> Option<SocketAddr> {
        self.cache
            .read()
            .ok()
            .and_then(|cache| cache.get(host)?.first().copied())
    }
}

pub(crate) fn normalize_dns_cache_host(host: &str) -> String {
    host.trim().trim_end_matches('.').to_ascii_lowercase()
}

#[cfg(test)]
mod tests {
    use std::net::SocketAddr;

    use super::SharedDnsResolver;

    #[test]
    fn cached_first_addr_returns_first_canonical_address_without_cloning_list() {
        let resolver = SharedDnsResolver::new();
        let first: SocketAddr = "192.0.2.1:80".parse().expect("valid address");
        let second: SocketAddr = "192.0.2.2:80".parse().expect("valid address");
        resolver.set_host_addrs("backend.example", [second, first]);

        assert_eq!(
            resolver.cached_first_addr_normalized("backend.example"),
            Some(first)
        );
        assert_eq!(
            resolver.cached_first_addr_normalized("missing.example"),
            None
        );
    }
}

fn canonicalize_socket_addrs<I>(addrs: I) -> Vec<SocketAddr>
where
    I: IntoIterator<Item = SocketAddr>,
{
    let mut addrs = addrs.into_iter().collect::<Vec<_>>();
    addrs.sort_unstable();
    addrs.dedup();
    addrs
}
