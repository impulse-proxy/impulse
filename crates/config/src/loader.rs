use serde_yaml::Value;

use crate::{
    bounded_file::{BoundedFileReadError, read_file_with_limit},
    config::{CURRENT_CONFIG_VERSION, Config, SUPPORTED_CONFIG_VERSIONS},
};

const MAX_CONFIG_FILE_BYTES: u64 = 4 * 1024 * 1024;

pub fn read_config(filename: &str) -> Result<Config, String> {
    let bytes = match read_file_with_limit(filename, MAX_CONFIG_FILE_BYTES) {
        Ok(bytes) => bytes,
        Err(BoundedFileReadError::Io(err)) => {
            return Err(format!(
                "Failed to read config file '{}': {}",
                filename, err
            ));
        }
        Err(BoundedFileReadError::NotAFile) => {
            return Err(format!(
                "Failed to read config file '{}': not a file",
                filename
            ));
        }
        Err(BoundedFileReadError::TooLarge) => {
            return Err(format!(
                "Failed to read config file '{}': exceeds maximum supported size ({} bytes)",
                filename, MAX_CONFIG_FILE_BYTES
            ));
        }
    };
    let text = String::from_utf8(bytes)
        .map_err(|err| format!("Failed to read config file '{}': {}", filename, err))?;

    parse_config_text(&text)
        .map_err(|err| format!("Could not parse YAML file '{}': {}", filename, err))
}

fn parse_config_text(text: &str) -> Result<Config, String> {
    let root: Value =
        serde_yaml::from_str(text).map_err(|err| format!("failed to parse YAML: {}", err))?;
    let config_version = extract_config_version(&root)?;
    ensure_supported_version(config_version)?;
    let root = migrate_to_current_version(root, config_version)?;
    let worker_threads_explicit = root
        .as_mapping()
        .and_then(|mapping| mapping.get("performance"))
        .and_then(Value::as_mapping)
        .is_some_and(|performance| performance.contains_key("worker_threads"));
    let mut config: Config = serde_yaml::from_str(text).map_err(|err| {
        format!(
            "failed to deserialize config structure: {}",
            detailed_deserialization_error(&root, &err.to_string())
        )
    })?;
    config.performance.worker_threads_explicit = worker_threads_explicit;
    apply_global_lb_fallback(&root, &mut config);
    Ok(config)
}

fn detailed_deserialization_error(root: &Value, error: &str) -> String {
    let Ok(json_root) = serde_json::to_value(root) else {
        return error.to_string();
    };
    let Err(json_error) = serde_json::from_value::<Config>(json_root) else {
        return error.to_string();
    };
    let detailed = json_error.to_string();
    let (message, location) = error
        .rsplit_once(" at line ")
        .map_or((error, None), |(message, location)| {
            (message, Some(location))
        });
    let path = [
        ": invalid type:",
        ": invalid value:",
        ": type mismatch:",
        ": unknown field:",
        ": missing field:",
        ": unknown variant:",
        ": invalid length:",
    ]
    .iter()
    .find_map(|marker| message.find(marker).map(|index| &message[..index]));
    let location = location.map_or_else(String::new, |location| format!(" at line {location}"));
    match path {
        Some(path) => format!("{path}: {detailed}{location}"),
        None => format!("{detailed}{location}"),
    }
}

fn extract_config_version(root: &Value) -> Result<u32, String> {
    let Some(root_map) = root.as_mapping() else {
        return Err("config root must be a YAML mapping/object".to_string());
    };

    let Some(version_value) = root_map.get("version") else {
        return Ok(CURRENT_CONFIG_VERSION);
    };

    let raw = version_value
        .as_u64()
        .ok_or_else(|| "config 'version' must be a positive integer".to_string())?;

    u32::try_from(raw).map_err(|_| format!("config 'version' value {} is out of range", raw))
}

fn ensure_supported_version(version: u32) -> Result<(), String> {
    if SUPPORTED_CONFIG_VERSIONS.contains(&version) {
        return Ok(());
    }

    let supported = SUPPORTED_CONFIG_VERSIONS
        .iter()
        .map(u32::to_string)
        .collect::<Vec<_>>()
        .join(", ");
    Err(format!(
        "unsupported config version '{}'; supported versions: [{}]",
        version, supported
    ))
}

fn migrate_to_current_version(root: Value, from_version: u32) -> Result<Value, String> {
    match from_version {
        CURRENT_CONFIG_VERSION => Ok(root),
        _ => Err(format!(
            "config version '{}' cannot be migrated to current version '{}'",
            from_version, CURRENT_CONFIG_VERSION
        )),
    }
}

fn apply_global_lb_fallback(root: &Value, config: &mut Config) {
    let Some(global_lb) = config.load_balancing.clone() else {
        return;
    };
    let Some(upstreams) = root
        .as_mapping()
        .and_then(|mapping| mapping.get("upstream"))
        .and_then(Value::as_mapping)
    else {
        return;
    };

    for (name, value) in upstreams {
        let name = name.as_str();
        let inherits_global_lb = value
            .as_mapping()
            .is_some_and(|mapping| !mapping.contains_key("load_balancing"));
        if inherits_global_lb && let Some(upstream) = config.upstream.get_mut(name) {
            upstream.load_balancing = global_lb.clone();
        }
    }
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::{MAX_CONFIG_FILE_BYTES, parse_config_text, read_config};

    #[test]
    fn applies_global_lb_to_upstream_without_override() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
load_balancing:
  type: consistent-hash
upstream:
  inherited:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
  explicit:
    load_balancing:
      type: random
    route:
      path_prefix: "/api"
    backends:
      - id: b2
        address: "http://127.0.0.1:7002"
        weight: 1
        health_check: {}
"#;

        let cfg = parse_config_text(yaml).expect("config should parse");
        assert_eq!(
            cfg.upstream
                .get("inherited")
                .map(|u| u.load_balancing.lb_type.as_str()),
            Some("consistent-hash")
        );
        assert_eq!(
            cfg.upstream
                .get("explicit")
                .map(|u| u.load_balancing.lb_type.as_str()),
            Some("random")
        );
    }

    #[test]
    fn rejects_unsupported_config_version() {
        let yaml = r#"
version: 2
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
upstream:
  default:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
"#;

        let err = parse_config_text(yaml).expect_err("version 2 should be rejected");
        assert!(err.contains("unsupported config version"));
    }

    #[test]
    fn rejects_unknown_top_level_field() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
upstream:
  default:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
unknown_root: true
"#;

        let err = parse_config_text(yaml).expect_err("unknown_root should be rejected");
        assert!(err.contains("unknown field"));
    }

    #[test]
    fn rejects_unknown_nested_field() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
upstream:
  default:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
performance:
  worker_threads: 1
  typo_field: 10
"#;

        let err = parse_config_text(yaml).expect_err("typo_field should be rejected");
        assert!(err.contains("unknown field"));
    }

    #[test]
    fn rejects_unknown_control_api_nested_field() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
upstream:
  default:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
observability:
  control_api:
    enabled: true
    address: "127.0.0.1"
    port: 9902
    health_path: "/health"
    ready_path: "/ready"
    runtime_path: "/admin/runtime"
    restart_path: "/admin/runtime/restart"
    auth_token: "token"
    unknown_control_field: true
"#;

        let err = parse_config_text(yaml).expect_err("unknown_control_field should be rejected");
        assert!(err.contains("unknown field"));
    }

    #[test]
    fn config_type_errors_include_the_value_and_expected_type() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: not-a-number
upstream: {}
"#;

        let err = parse_config_text(yaml).expect_err("string port should fail to deserialize");

        assert!(
            err.contains("invalid type: string \"not-a-number\", expected u16"),
            "unexpected type error: {err}"
        );
    }

    #[test]
    fn unknown_field_errors_list_valid_fields() {
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  bogus_key: true
upstream: {}
"#;

        let err = parse_config_text(yaml).expect_err("unknown listener key should fail");

        assert!(
            err.contains(
                "unknown field `bogus_key`, expected one of `protocol`, `port`, `address`, `tls`"
            ),
            "unexpected unknown-field error: {err}"
        );
    }

    #[test]
    fn read_config_rejects_oversized_yaml_before_parse() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("oversized.yaml");
        fs::write(&path, vec![b'x'; (MAX_CONFIG_FILE_BYTES as usize) + 1]).expect("write");

        let err = read_config(path.to_string_lossy().as_ref()).expect_err("oversized config");

        assert!(err.contains("exceeds maximum supported size"));
    }

    #[test]
    fn read_config_accepts_normal_sized_valid_yaml() {
        let dir = tempdir().expect("tempdir");
        let path = dir.path().join("config.yaml");
        let yaml = r#"
version: 1
listen:
  protocol: http3
  address: "127.0.0.1"
  port: 9889
  tls:
    cert: "certs/cert.pem"
    key: "certs/key.pem"
upstream:
  default:
    route:
      path_prefix: "/"
    backends:
      - id: b1
        address: "http://127.0.0.1:7001"
        weight: 1
        health_check: {}
"#;
        fs::write(&path, yaml).expect("write");

        let cfg = read_config(path.to_string_lossy().as_ref()).expect("valid config file");

        assert_eq!(cfg.version, 1);
        assert!(cfg.upstream.contains_key("default"));
    }
}
