use std::collections::{BTreeMap, HashSet};
use std::fmt;

use ed25519_dalek::{Signature, VerifyingKey};
use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::{Deserialize, Serialize};
use serde_json::{Map, Number, Value};
use usf_contracts::canon::{
    parse_strict_json_value, validate_nfc, JSON_SAFE_INT_MAX, JSON_SAFE_INT_MIN, JSON_SAFE_UINT_MAX,
};
use usf_contracts::UsfContractError;

/// Versão canônica do contrato F6 de assurance independente em `arkhe-chain`.
///
/// Espelha `INDEPENDENT_ASSURANCE_VERSION` em
/// `arkhe-chain/cognition/arkhe-runtime/arkhe_runtime/independent_assurance.py`.
pub const INDEPENDENT_ASSURANCE_VERSION_V1: &str = "arkhe.f6.independent-assurance.v1";

/// Separador de domínio canônico para assinaturas Ed25519 de replicação cega.
///
/// Espelha `BLIND_REPLICATION_SIGNATURE_DOMAIN` em
/// `arkhe-chain/cognition/arkhe-runtime/arkhe_runtime/independent_assurance.py`.
pub const BLIND_REPLICATION_SIGNATURE_DOMAIN_V1: &[u8] = b"ARKHE:F6:BLIND_REPLICATION:v1\0";

/// Papel institucional do avaliador externo/terceiro em TCB isolado.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExternalEvaluatorRole {
    IndependentAuditor,
    BlindReplicator,
    AdversarialVerifier,
}

/// Modo de replicação conduzido pelo avaliador externo.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ReplicationMode {
    Blind,
    OpenReplay,
}

/// Estados canônicos de veredito do `AGIValidationGate` (fail-closed).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum AssuranceGateStatus {
    VerifiedInProtocolScope,
    NotDemonstrated,
    Inconclusive,
    Failed,
}

/// Identidade imutável de um avaliador externo/terceiro com TCB isolado.
///
/// A ordem dos campos corresponde exatamente a `ExternalEvaluatorIdentity.to_canonical_dict()`
/// em `independent_assurance.py` para serialização JSON canônica determinística.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExternalEvaluatorIdentity {
    pub credential_id: String,
    pub evaluator_id: String,
    pub organization: String,
    pub process_id: String,
    pub pubkey_hex: String,
    pub role: ExternalEvaluatorRole,
}

impl ExternalEvaluatorIdentity {
    fn normalized(&self) -> Self {
        Self {
            credential_id: self.credential_id.trim().to_string(),
            evaluator_id: self.evaluator_id.trim().to_string(),
            organization: self.organization.trim().to_string(),
            process_id: self.process_id.trim().to_string(),
            pubkey_hex: self.pubkey_hex.trim().to_ascii_lowercase(),
            role: self.role,
        }
    }
}

/// Manifesto canônico de replicação independente v1 emitido por `independent_assurance.py`.
///
/// Alinha `arkhe-os-verify` diretamente ao schema JSON de `BlindReplicationAttestation`
/// (`arkhe.f6.independent-assurance.v1`), eliminando adaptadores paralelos e structs
/// locais divergentes.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReplicationManifestV1 {
    pub assurance_version: String,
    pub criteria_satisfied: bool,
    pub environment_digest: String,
    pub evaluator: ExternalEvaluatorIdentity,
    pub expires_at: u64,
    pub replicated_artifact_digest: String,
    pub replicated_at: u64,
    pub replicated_bundle_digest: String,
    pub replicated_dependency_root_digest: String,
    pub replicated_metrics: BTreeMap<String, f64>,
    pub replicated_verdict: AssuranceGateStatus,
    pub replication_id: String,
    pub replication_mode: ReplicationMode,
    pub signature_hex: String,
    /// Índice opcional da folha para prova de inclusão Merkle no pipeline de 4 gates.
    #[serde(default, skip_serializing_if = "is_zero_u64")]
    pub leaf_index: u64,
    /// Nós irmãos opcionais para prova de inclusão Merkle no pipeline de 4 gates.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub siblings: Vec<String>,
}

/// Payload canônico assinado por `sign_blind_replication_attestation` em `independent_assurance.py`.
///
/// A ordem alfabética dos campos espelha `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
#[derive(Debug, Serialize)]
struct CanonicalReplicationSigningPayload {
    assurance_version: String,
    criteria_satisfied: bool,
    environment_digest: String,
    evaluator: ExternalEvaluatorIdentity,
    expires_at: u64,
    replicated_artifact_digest: String,
    replicated_at: u64,
    replicated_bundle_digest: String,
    replicated_dependency_root_digest: String,
    replicated_metrics: BTreeMap<String, f64>,
    replicated_verdict: AssuranceGateStatus,
    replication_id: String,
    replication_mode: ReplicationMode,
}

/// Erro fail-closed ao fazer parsing ou validar um [`ReplicationManifestV1`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReplicationManifestError {
    MalformedJson(String),
    UnsupportedVersion { expected: String, received: String },
    MissingRequiredField(&'static str),
    InvalidTimeWindow { replicated_at: u64, expires_at: u64 },
    InvalidHexDigest { field: String, reason: String },
    NonFiniteMetric { metric: String },
    InvalidVerifyingKey(String),
    SignatureRejected(String),
    SerializationFailed(String),
}

impl fmt::Display for ReplicationManifestError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MalformedJson(err) => {
                write!(f, "manifesto ReplicationManifestV1 JSON malformado: {err}")
            }
            Self::UnsupportedVersion { expected, received } => write!(
                f,
                "versão assurance_version incompatível: esperado '{expected}', recebido '{received}'"
            ),
            Self::MissingRequiredField(field) => {
                write!(f, "campo obrigatório ausente ou vazio: '{field}'")
            }
            Self::InvalidTimeWindow {
                replicated_at,
                expires_at,
            } => write!(
                f,
                "janela temporal inválida: expires_at ({expires_at}) deve ser maior que replicated_at ({replicated_at})"
            ),
            Self::InvalidHexDigest { field, reason } => {
                write!(f, "digest/chave hexadecimal inválido em '{field}': {reason}")
            }
            Self::NonFiniteMetric { metric } => {
                write!(f, "métrica '{metric}' deve ser finita (NaN/Inf proibidos)")
            }
            Self::InvalidVerifyingKey(err) => {
                write!(f, "chave pública Ed25519 inválida no manifesto: {err}")
            }
            Self::SignatureRejected(err) => {
                write!(f, "assinatura Ed25519 do manifesto rejeitada: {err}")
            }
            Self::SerializationFailed(err) => {
                write!(f, "falha ao serializar payload canônico do manifesto: {err}")
            }
        }
    }
}

impl std::error::Error for ReplicationManifestError {}

/// Manifesto [`ReplicationManifestV1`] validado estruturalmente e com digests/chaves decodificados.
#[derive(Debug, Clone, PartialEq)]
pub struct DecodedReplicationManifest {
    pub manifest: ReplicationManifestV1,
    pub replicated_bundle_digest: [u8; 32],
    pub replicated_artifact_digest: [u8; 32],
    pub replicated_dependency_root_digest: [u8; 32],
    pub environment_digest: [u8; 32],
    pub evaluator_pubkey: [u8; 32],
    pub signature: [u8; 64],
    pub siblings: Vec<[u8; 32]>,
}

impl ReplicationManifestV1 {
    /// Faz o parsing estrito F0.1 (UTF-8 + NFC + sem chaves duplicadas + sem números não finitos)
    /// de um JSON `ReplicationManifestV1`, valida versão, campos obrigatórios, janela temporal,
    /// métricas finitas e digests hexadecimais.
    pub fn parse_json(
        bytes: &[u8],
    ) -> Result<DecodedReplicationManifest, ReplicationManifestError> {
        let raw_str = std::str::from_utf8(bytes).map_err(|err| {
            ReplicationManifestError::MalformedJson(format!("UTF-8 inválido: {err}"))
        })?;
        let value = match parse_strict_json_value(raw_str) {
            Ok(v) => v,
            Err(UsfContractError::ForbiddenFloat { ref path })
                if path.starts_with("$.replicated_metrics.") =>
            {
                parse_strict_json_with_finite_metrics(raw_str)?
            }
            Err(err) => return Err(ReplicationManifestError::MalformedJson(err.to_string())),
        };
        let parsed: Self = serde_json::from_value(value)
            .map_err(|err| ReplicationManifestError::MalformedJson(err.to_string()))?;
        parsed.decode()
    }

    /// Valida o manifesto e decodifica todos os digests, chave pública e assinatura Ed25519.
    pub fn decode(self) -> Result<DecodedReplicationManifest, ReplicationManifestError> {
        if self.assurance_version != INDEPENDENT_ASSURANCE_VERSION_V1 {
            return Err(ReplicationManifestError::UnsupportedVersion {
                expected: INDEPENDENT_ASSURANCE_VERSION_V1.to_string(),
                received: self.assurance_version,
            });
        }
        require_non_empty(&self.replication_id, "replication_id")?;
        require_non_empty(&self.evaluator.evaluator_id, "evaluator.evaluator_id")?;
        require_non_empty(&self.evaluator.organization, "evaluator.organization")?;
        require_non_empty(&self.evaluator.credential_id, "evaluator.credential_id")?;
        require_non_empty(&self.evaluator.process_id, "evaluator.process_id")?;

        if self.expires_at <= self.replicated_at {
            return Err(ReplicationManifestError::InvalidTimeWindow {
                replicated_at: self.replicated_at,
                expires_at: self.expires_at,
            });
        }

        for (metric, value) in &self.replicated_metrics {
            if !value.is_finite() {
                return Err(ReplicationManifestError::NonFiniteMetric {
                    metric: metric.clone(),
                });
            }
        }

        let replicated_bundle_digest = decode_strict_lower_hex::<32>(
            &self.replicated_bundle_digest,
            "replicated_bundle_digest",
        )?;
        let replicated_artifact_digest = decode_strict_lower_hex::<32>(
            &self.replicated_artifact_digest,
            "replicated_artifact_digest",
        )?;
        let replicated_dependency_root_digest = decode_strict_lower_hex::<32>(
            &self.replicated_dependency_root_digest,
            "replicated_dependency_root_digest",
        )?;
        let environment_digest =
            decode_strict_lower_hex::<32>(&self.environment_digest, "environment_digest")?;
        let evaluator_pubkey =
            decode_strict_lower_hex::<32>(&self.evaluator.pubkey_hex, "evaluator.pubkey_hex")?;
        let signature = decode_strict_lower_hex::<64>(&self.signature_hex, "signature_hex")?;

        let mut siblings = Vec::with_capacity(self.siblings.len());
        for (idx, sibling) in self.siblings.iter().enumerate() {
            let decoded = decode_strict_lower_hex::<32>(sibling, &format!("siblings[{idx}]"))?;
            siblings.push(decoded);
        }

        Ok(DecodedReplicationManifest {
            manifest: self,
            replicated_bundle_digest,
            replicated_artifact_digest,
            replicated_dependency_root_digest,
            environment_digest,
            evaluator_pubkey,
            signature,
            siblings,
        })
    }

    /// Serializa o payload canônico de assinatura em JSON UTF-8 compacto com chaves ordenadas,
    /// byte-a-byte idêntico a `canonical_json_bytes(BlindReplicationAttestation.canonical_signing_payload())`.
    pub fn canonical_signing_payload_bytes(&self) -> Result<Vec<u8>, ReplicationManifestError> {
        let mut normalized_metrics = BTreeMap::new();
        for (key, value) in &self.replicated_metrics {
            if !value.is_finite() {
                return Err(ReplicationManifestError::NonFiniteMetric {
                    metric: key.clone(),
                });
            }
            let rounded = (value * 1_000_000.0).round() / 1_000_000.0;
            let clean = if rounded == 0.0 { 0.0 } else { rounded };
            normalized_metrics.insert(key.clone(), clean);
        }

        let payload = CanonicalReplicationSigningPayload {
            assurance_version: self.assurance_version.clone(),
            criteria_satisfied: self.criteria_satisfied,
            environment_digest: self.environment_digest.trim().to_ascii_lowercase(),
            evaluator: self.evaluator.normalized(),
            expires_at: self.expires_at,
            replicated_artifact_digest: self.replicated_artifact_digest.trim().to_ascii_lowercase(),
            replicated_at: self.replicated_at,
            replicated_bundle_digest: self.replicated_bundle_digest.trim().to_ascii_lowercase(),
            replicated_dependency_root_digest: self
                .replicated_dependency_root_digest
                .trim()
                .to_ascii_lowercase(),
            replicated_metrics: normalized_metrics,
            replicated_verdict: self.replicated_verdict,
            replication_id: self.replication_id.trim().to_string(),
            replication_mode: self.replication_mode,
        };

        serde_json::to_vec(&payload)
            .map_err(|err| ReplicationManifestError::SerializationFailed(err.to_string()))
    }

    /// Constrói a mensagem canônica com separador de domínio (`ARKHE:F6:BLIND_REPLICATION:v1\0`)
    /// assinada em Ed25519 pelo avaliador externo.
    pub fn canonical_signing_message(&self) -> Result<Vec<u8>, ReplicationManifestError> {
        let payload_bytes = self.canonical_signing_payload_bytes()?;
        let mut message =
            Vec::with_capacity(BLIND_REPLICATION_SIGNATURE_DOMAIN_V1.len() + payload_bytes.len());
        message.extend_from_slice(BLIND_REPLICATION_SIGNATURE_DOMAIN_V1);
        message.extend_from_slice(&payload_bytes);
        Ok(message)
    }
}

impl DecodedReplicationManifest {
    /// Verifica de forma estrita a assinatura Ed25519 do manifesto sobre
    /// `BLIND_REPLICATION_SIGNATURE_DOMAIN_V1 || canonical_signing_payload_bytes()`.
    pub fn verify_signature(&self) -> Result<(), ReplicationManifestError> {
        let verifying_key = VerifyingKey::from_bytes(&self.evaluator_pubkey)
            .map_err(|err| ReplicationManifestError::InvalidVerifyingKey(err.to_string()))?;
        let signature = Signature::from_bytes(&self.signature);
        let message = self.manifest.canonical_signing_message()?;
        verifying_key
            .verify_strict(&message, &signature)
            .map_err(|err| ReplicationManifestError::SignatureRejected(err.to_string()))
    }
}

const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

fn require_non_empty(value: &str, field: &'static str) -> Result<(), ReplicationManifestError> {
    if value.trim().is_empty() {
        return Err(ReplicationManifestError::MissingRequiredField(field));
    }
    Ok(())
}

fn decode_strict_lower_hex<const N: usize>(
    input: &str,
    field: &str,
) -> Result<[u8; N], ReplicationManifestError> {
    let expected_len = N * 2;
    if input.len() != expected_len {
        return Err(ReplicationManifestError::InvalidHexDigest {
            field: field.to_string(),
            reason: format!(
                "esperados {expected_len} caracteres hexadecimais minúsculos, recebidos {}",
                input.len()
            ),
        });
    }
    let mut out = [0u8; N];
    let bytes = input.as_bytes();
    for i in 0..N {
        let hi = strict_lower_hex_nibble(bytes[i * 2], field)?;
        let lo = strict_lower_hex_nibble(bytes[i * 2 + 1], field)?;
        out[i] = (hi << 4) | lo;
    }
    Ok(out)
}

fn strict_lower_hex_nibble(byte: u8, field: &str) -> Result<u8, ReplicationManifestError> {
    match byte {
        b'0'..=b'9' => Ok(byte - b'0'),
        b'a'..=b'f' => Ok(byte - b'a' + 10),
        _ => Err(ReplicationManifestError::InvalidHexDigest {
            field: field.to_string(),
            reason: "caractere fora de hexadecimal minúsculo [0-9a-f]".to_string(),
        }),
    }
}

/// Parsing JSON estrito F0.1 para `ReplicationManifestV1` quando há métricas
/// de ponto flutuante finitas sob `$.replicated_metrics.*` (contrato `arkhe-chain`).
///
/// Mantém todas as garantias de `usf_contracts::canon::parse_strict_json_value`
/// (sem BOM, sem chaves duplicadas em qualquer profundidade, NFC, inteiros seguros,
/// sem bytes extras) e rejeita ponto flutuante fora de `$.replicated_metrics.*`.
fn parse_strict_json_with_finite_metrics(raw: &str) -> Result<Value, ReplicationManifestError> {
    if raw.starts_with('\u{FEFF}') {
        return Err(ReplicationManifestError::MalformedJson(
            "BOM UTF-8 proibido".to_string(),
        ));
    }
    if raw.trim().is_empty() {
        return Err(ReplicationManifestError::MalformedJson(
            "entrada JSON vazia".to_string(),
        ));
    }

    let mut de = serde_json::Deserializer::from_str(raw);
    let mut first_error: Option<String> = None;
    let seed = StrictMetricsValueSeed {
        path: "$".to_string(),
        first_error: &mut first_error,
    };
    let parsed = seed.deserialize(&mut de);
    if let Some(err) = first_error {
        return Err(ReplicationManifestError::MalformedJson(err));
    }
    let value = parsed.map_err(|err| ReplicationManifestError::MalformedJson(err.to_string()))?;
    de.end()
        .map_err(|err| ReplicationManifestError::MalformedJson(err.to_string()))?;
    Ok(value)
}

struct StrictMetricsValueSeed<'a> {
    path: String,
    first_error: &'a mut Option<String>,
}

impl<'de> DeserializeSeed<'de> for StrictMetricsValueSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        deserializer.deserialize_any(StrictMetricsValueVisitor {
            path: self.path,
            first_error: self.first_error,
        })
    }
}

struct StrictMetricsValueVisitor<'a> {
    path: String,
    first_error: &'a mut Option<String>,
}

impl StrictMetricsValueVisitor<'_> {
    fn record_error(&mut self, msg: String) {
        if self.first_error.is_none() {
            *self.first_error = Some(msg);
        }
    }
}

impl<'de> Visitor<'de> for StrictMetricsValueVisitor<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("valor JSON estrito F0.1 para ReplicationManifestV1")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(mut self, v: i64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !(JSON_SAFE_INT_MIN..=JSON_SAFE_INT_MAX).contains(&v) {
            self.record_error(format!(
                "inteiro fora do intervalo seguro JSON em '{}': {v}",
                self.path
            ));
            return Err(de::Error::custom("inteiro fora do intervalo seguro JSON"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(mut self, v: u64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if v > JSON_SAFE_UINT_MAX {
            self.record_error(format!(
                "inteiro fora do intervalo seguro JSON em '{}': {v}",
                self.path
            ));
            return Err(de::Error::custom("inteiro fora do intervalo seguro JSON"));
        }
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(mut self, v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !self.path.starts_with("$.replicated_metrics.") {
            self.record_error(format!(
                "ponto flutuante proibido fora de replicated_metrics em '{}'",
                self.path
            ));
            return Err(de::Error::custom(
                "ponto flutuante proibido sob USF-CANON-1",
            ));
        }
        if !v.is_finite() {
            self.record_error(format!("número não finito em '{}'", self.path));
            return Err(de::Error::custom("número não finito proibido"));
        }
        let num = Number::from_f64(v).ok_or_else(|| {
            self.record_error(format!("número não finito em '{}'", self.path));
            de::Error::custom("número não finito proibido")
        })?;
        Ok(Value::Number(num))
    }

    fn visit_str<E>(mut self, v: &str) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if let Err(err) = validate_nfc(v, &self.path) {
            self.record_error(err.to_string());
            return Err(de::Error::custom("string fora de Unicode NFC"));
        }
        Ok(Value::String(v.to_string()))
    }

    fn visit_string<E>(mut self, v: String) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        if let Err(err) = validate_nfc(&v, &self.path) {
            self.record_error(err.to_string());
            return Err(de::Error::custom("string fora de Unicode NFC"));
        }
        Ok(Value::String(v))
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let mut items = Vec::new();
        let mut idx = 0usize;
        while let Some(elem) = seq.next_element_seed(StrictMetricsValueSeed {
            path: format!("{}[{idx}]", self.path),
            first_error: self.first_error,
        })? {
            items.push(elem);
            idx += 1;
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(mut self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let mut seen = HashSet::new();
        let mut out = Map::new();
        while let Some(key) = map.next_key::<String>()? {
            let child_path = if self.path == "$" {
                format!("$.{key}")
            } else {
                format!("{}.{key}", self.path)
            };
            if let Err(err) = validate_nfc(&key, &child_path) {
                self.record_error(err.to_string());
                return Err(de::Error::custom("chave JSON fora de Unicode NFC"));
            }
            if !seen.insert(key.clone()) {
                self.record_error(format!("chave JSON duplicada '{}' em '{}'", key, self.path));
                return Err(de::Error::custom("chave JSON duplicada detectada"));
            }
            let val = map.next_value_seed(StrictMetricsValueSeed {
                path: child_path,
                first_error: self.first_error,
            })?;
            out.insert(key, val);
        }
        Ok(Value::Object(out))
    }
}
