use super::*;

#[derive(Debug, Deserialize, Serialize, Clone, Default, PartialEq, Eq)]
#[serde(default)]
#[serde(deny_unknown_fields)]
pub struct Secrets {
    pub default_provider: Option<String>,
    pub providers: HashMap<String, SecretProvider>,
}

#[derive(Debug, Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum SecretProvider {
    File {
        #[serde(default)]
        base_dir: Option<String>,
    },
}

#[derive(Deserialize, Serialize, Clone, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct SecretRef {
    #[serde(rename = "ref")]
    #[serde(serialize_with = "serialize_redacted_secret_reference")]
    pub reference: String,
}

fn serialize_redacted_secret_reference<S>(
    _reference: &String,
    serializer: S,
) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    // Literal references contain the secret inline. Keep file-backed
    // references serializable so generated runtime configs remain usable.
    let safe_reference = if _reference.starts_with("literal:") {
        "literal:<redacted>"
    } else {
        _reference
    };
    serializer.serialize_str(safe_reference)
}

impl std::fmt::Debug for SecretRef {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let Self { reference: _ } = self;
        formatter
            .debug_struct("SecretRef")
            .field("reference", &"<redacted>")
            .finish()
    }
}

impl SecretRef {
    pub fn scheme(&self) -> Option<&str> {
        self.reference.split_once(':').map(|(scheme, _)| scheme)
    }

    pub fn raw_value(&self) -> &str {
        &self.reference
    }
}
