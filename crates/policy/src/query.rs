use percent_encoding::percent_decode_str;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum QueryValueError {
    Invalid,
}

pub(crate) fn extract_query_value(
    path: &str,
    parameter: &str,
) -> Result<Option<String>, QueryValueError> {
    let Some((_, query)) = path.split_once('?') else {
        return Ok(None);
    };

    let mut result = None;
    for pair in query.split('&') {
        let (name, value) = pair.split_once('=').unwrap_or((pair, ""));
        let name = decode_query_component(name)?;
        if name != parameter {
            continue;
        }
        if result.is_some() {
            return Err(QueryValueError::Invalid);
        }
        result = Some(decode_query_component(value)?);
    }
    Ok(result)
}

fn decode_query_component(value: &str) -> Result<String, QueryValueError> {
    let bytes = value.as_bytes();
    let mut index = 0;
    while index < bytes.len() {
        if bytes[index] == b'%' {
            if index + 2 >= bytes.len()
                || !bytes[index + 1].is_ascii_hexdigit()
                || !bytes[index + 2].is_ascii_hexdigit()
            {
                return Err(QueryValueError::Invalid);
            }
            index += 3;
        } else {
            index += 1;
        }
    }

    let replaced_plus;
    let value = if value.as_bytes().contains(&b'+') {
        replaced_plus = value.replace('+', " ");
        replaced_plus.as_str()
    } else {
        value
    };
    percent_decode_str(value)
        .decode_utf8()
        .map(|decoded| decoded.into_owned())
        .map_err(|_| QueryValueError::Invalid)
}

#[cfg(test)]
mod tests {
    use super::{QueryValueError, extract_query_value};

    #[test]
    fn decodes_query_parameter_names_values_and_form_spaces() {
        assert_eq!(
            extract_query_value("/api?%74enant=acme%2Binc&other=ignored", "tenant"),
            Ok(Some("acme+inc".to_string()))
        );
        assert_eq!(
            extract_query_value("/api?tenant=acme+inc", "tenant"),
            Ok(Some("acme inc".to_string()))
        );
    }

    #[test]
    fn rejects_malformed_percent_escapes_and_invalid_utf8() {
        assert_eq!(
            extract_query_value("/api?tenant=%A", "tenant"),
            Err(QueryValueError::Invalid)
        );
        assert_eq!(
            extract_query_value("/api?tenant=%FF", "tenant"),
            Err(QueryValueError::Invalid)
        );
    }

    #[test]
    fn rejects_duplicate_names_after_decoding() {
        assert_eq!(
            extract_query_value("/api?tenant=first&%74enant=second", "tenant"),
            Err(QueryValueError::Invalid)
        );
        assert_eq!(
            extract_query_value("/api?tenant=first&tenant", "tenant"),
            Err(QueryValueError::Invalid)
        );
    }

    #[test]
    fn query_names_are_case_sensitive_after_decoding() {
        let target = "/api?Tenant=upper&tenant=lower&%54ENANT=encoded";
        for (name, expected) in [
            ("Tenant", "upper"),
            ("tenant", "lower"),
            ("TENANT", "encoded"),
        ] {
            assert_eq!(
                extract_query_value(target, name),
                Ok(Some(expected.to_string()))
            );
        }
        assert_eq!(extract_query_value(target, "tEnAnT"), Ok(None));
    }
}
