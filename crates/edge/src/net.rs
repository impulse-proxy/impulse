use std::net::{IpAddr, SocketAddr};

/// Formats an address and port in socket-address form, including brackets for IPv6.
pub(crate) fn format_bind_address(address: &str, port: u16) -> String {
    match address.parse::<IpAddr>() {
        Ok(ip_address) => SocketAddr::new(ip_address, port).to_string(),
        Err(_) => format!("{address}:{port}"),
    }
}

#[cfg(test)]
mod tests {
    use super::format_bind_address;

    #[test]
    fn formats_ipv6_bind_addresses_with_brackets() {
        let bind_address = format_bind_address("::1", 9889);
        assert_eq!(bind_address, "[::1]:9889");
        assert_eq!(
            bind_address
                .parse::<std::net::SocketAddr>()
                .expect("valid IPv6 socket address"),
            "[::1]:9889".parse().expect("expected IPv6 socket address")
        );
    }

    #[test]
    fn preserves_ipv4_and_hostname_bind_address_forms() {
        assert_eq!(format_bind_address("127.0.0.1", 9889), "127.0.0.1:9889");
        assert_eq!(format_bind_address("localhost", 9889), "localhost:9889");
    }

    #[test]
    fn preserves_already_bracketed_ipv6_bind_addresses() {
        assert_eq!(format_bind_address("[::1]", 9889), "[::1]:9889");
    }
}
