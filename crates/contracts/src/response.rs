use http::StatusCode;

/// Returns whether an HTTP response status cannot carry response content.
pub fn response_status_forbids_body(status: StatusCode) -> bool {
    status.is_informational()
        || status == StatusCode::NO_CONTENT
        || status == StatusCode::RESET_CONTENT
        || status == StatusCode::NOT_MODIFIED
}

#[cfg(test)]
mod tests {
    use http::StatusCode;

    use super::response_status_forbids_body;

    #[test]
    fn identifies_all_bodyless_statuses() {
        for code in 100..=599 {
            let status = StatusCode::from_u16(code).expect("valid status code");
            let expected = (100..200).contains(&code) || matches!(code, 204 | 205 | 304);
            assert_eq!(
                response_status_forbids_body(status),
                expected,
                "status {code}"
            );
        }
    }
}
