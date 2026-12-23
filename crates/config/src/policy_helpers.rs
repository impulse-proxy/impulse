/// Returns whether the configured methods are safe for HTTP/3 early data.
pub(crate) fn early_data_methods_are_safe(methods: &[String]) -> bool {
    !methods.is_empty()
        && methods
            .iter()
            .all(|method| matches!(method.trim(), "GET" | "HEAD"))
}

pub(crate) fn address_text_error(address: &str) -> Option<&'static str> {
    if address.trim().is_empty() {
        Some("must not be empty or whitespace")
    } else if address.trim() != address {
        Some("must not have leading or trailing whitespace")
    } else {
        None
    }
}
