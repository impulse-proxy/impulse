pub mod endpoint;
pub mod init;

/// Returns the request path without query values that may contain credentials.
#[must_use]
pub fn request_path_for_telemetry(target: &str) -> &str {
    target.split_once('?').map_or(target, |(path, _)| path)
}

#[cfg(test)]
mod tests {
    use super::request_path_for_telemetry;

    #[test]
    fn removes_secret_query_values_without_changing_the_request_target() {
        let target = String::from("/download?token=secret&next=/private?key=another-secret");
        assert_eq!(request_path_for_telemetry(&target), "/download");
        assert_eq!(
            target,
            "/download?token=secret&next=/private?key=another-secret"
        );
    }

    #[test]
    fn preserves_paths_without_a_query() {
        for path in ["/", "/api/items", "/api/%3Ftoken=path-value", "", "-"] {
            assert_eq!(request_path_for_telemetry(path), path);
        }
    }

    #[test]
    fn removes_an_empty_query() {
        assert_eq!(request_path_for_telemetry("/api/items?"), "/api/items");
    }
}
