// Parser estrito F0.1 de envelope DSSE
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct DsseEnvelope {
    #[serde(rename = "payloadType")]
    pub payload_type: String,
    pub payload: String,
    pub signatures: Vec<DsseSignature>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct DsseSignature {
    pub sig: String,
    #[serde(rename = "keyid")]
    pub keyid: Option<String>,
}

pub fn parse_dsse(content: &str) -> Result<DsseEnvelope, serde_json::Error> {
    let value = usf_contracts::canon::parse_strict_json_value(content)
        .map_err(<serde_json::Error as serde::de::Error>::custom)?;
    serde_json::from_value(value)
}
