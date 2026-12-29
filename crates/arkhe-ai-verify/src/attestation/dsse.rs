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
    arkhe_usf::canonical::parse_closed_json(content.as_bytes())
        .map_err(<serde_json::Error as serde::de::Error>::custom)
}
