// Parser estrito F0.1 de .sigstore.json
use serde::{Deserialize, Serialize};

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct SigstoreBundle {
    #[serde(rename = "mediaType")]
    pub media_type: String,
    #[serde(rename = "verificationMaterial")]
    pub verification_material: VerificationMaterial,
    #[serde(rename = "messageSignature")]
    pub message_signature: MessageSignature,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct VerificationMaterial {
    #[serde(rename = "publicKey")]
    pub public_key: Option<PublicKey>,
    #[serde(rename = "tlogEntries")]
    pub tlog_entries: Vec<TlogEntry>,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct PublicKey {
    pub hint: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct TlogEntry {
    #[serde(rename = "logIndex")]
    pub log_index: String,
    #[serde(rename = "logId")]
    pub log_id: LogId,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct LogId {
    #[serde(rename = "keyId")]
    pub key_id: String,
}

#[derive(Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct MessageSignature {
    pub signature: String,
}

pub fn parse_bundle(content: &str) -> Result<SigstoreBundle, serde_json::Error> {
    let value = usf_contracts::canon::parse_strict_json_value(content)
        .map_err(<serde_json::Error as serde::de::Error>::custom)?;
    serde_json::from_value(value)
}
