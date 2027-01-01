//! Canonicalização determinística `USF-CANON-1` delegada ao SSOT `usf-contracts::canon`.
//!
//! Toda a lógica de validação estrita (`USF-CANON-1`), serialização **RFC 8785 (JCS)**
//! e cálculo de digest `SHA-256` é provida diretamente por
//! `rafael-arkhe/arkhe-chain/kernel/usf-contracts` (`usf_contracts::canon`).
//!
//! Este módulo mantém apenas a adaptação de fronteira para `UsfError` e os modos de
//! canonicalização do runtime OS (`CanonicalizationMode`, prefixo `sha256:<64 hex>`).

use arkhe_os_core::pqc::{
    sign_with_profile, verify_with_policy, PqcPolicyMode, PqcSignatureBundle, PqcSignatureProfile,
};
use serde::de::DeserializeOwned;
use serde::Serialize;
use unicode_normalization::UnicodeNormalization;
use usf_contracts::UsfContractError;

pub use usf_contracts::canon::{
    canonical_jcs_bytes, canonical_jcs_string, from_strict_json, parse_strict_json_value,
    sha256_bytes_hex, sha256_jcs_hex, validate_canon_value, validate_nfc, validate_sha256_hex,
    JSON_SAFE_INT_MAX, JSON_SAFE_INT_MIN, JSON_SAFE_UINT_MAX,
};

use crate::contracts::{CanonicalizationMode, UsfError};

/// Valida entrada como `UTF-8` válido e normaliza em Unicode `NFC`.
pub fn canonicalize_utf8_nfc_bytes(input: &[u8]) -> Result<String, UsfError> {
    let text = std::str::from_utf8(input).map_err(|err| UsfError::InvalidUtf8 {
        detail: err.to_string(),
    })?;
    let normalized = normalize_nfc(text);
    validate_nfc(&normalized, "$").map_err(map_contract_error)?;
    Ok(normalized)
}

/// Normaliza uma string `UTF-8` em Unicode `NFC`.
pub fn normalize_nfc(input: &str) -> String {
    input.nfc().collect()
}

/// Calcula o digest `SHA-256` no formato normativo `sha256:<64 hex lowercase>`,
/// delegando o cálculo ao SSOT `usf_contracts::canon::sha256_bytes_hex`.
pub fn sha256_digest(bytes: &[u8]) -> String {
    format!("sha256:{}", sha256_bytes_hex(bytes))
}

/// Aplica o modo de canonicalização declarado em `AC` e retorna os bytes canônicos.
pub fn canonicalize_payload(
    raw_bytes: &[u8],
    mode: CanonicalizationMode,
) -> Result<Vec<u8>, UsfError> {
    match mode {
        CanonicalizationMode::RawBytes => Ok(raw_bytes.to_vec()),
        CanonicalizationMode::Utf8NfcText => {
            let normalized = canonicalize_utf8_nfc_bytes(raw_bytes)?;
            Ok(normalized.into_bytes())
        }
        CanonicalizationMode::Utf8NfcRfc8785Jcs => {
            let canonical_json = canonicalize_jcs_bytes(raw_bytes)?;
            Ok(canonical_json.into_bytes())
        }
    }
}

/// Calcula o digest `SHA-256` de um payload após a canonicalização declarada em `AC`.
pub fn digest_for_mode(raw_bytes: &[u8], mode: CanonicalizationMode) -> Result<String, UsfError> {
    let canonical = canonicalize_payload(raw_bytes, mode)?;
    Ok(sha256_digest(&canonical))
}

/// Valida `UTF-8`, normaliza `NFC`, rejeita chaves duplicadas e números não finitos
/// e serializa em **RFC 8785 (JCS)** via `usf_contracts::canon`.
pub fn canonicalize_jcs_bytes(raw_bytes: &[u8]) -> Result<String, UsfError> {
    let normalized = canonicalize_utf8_nfc_bytes(raw_bytes)?;
    canonicalize_jcs_str(&normalized)
}

/// Canonicaliza um texto JSON em **RFC 8785 (JCS)** após normalização `NFC`,
/// delegando o parsing estrito e a serialização canônica ao SSOT `usf_contracts::canon`.
pub fn canonicalize_jcs_str(raw: &str) -> Result<String, UsfError> {
    let normalized = normalize_nfc(raw);
    let prepared = preprocess_jcs_input(&normalized)?;
    let value = parse_strict_json_value(&prepared).map_err(map_contract_error)?;
    canonical_jcs_string(&value).map_err(map_contract_error)
}

/// Calcula o digest `SHA-256` canônico (`UTF-8` + `NFC` + `RFC 8785 JCS`) de bytes JSON.
pub fn canonical_json_digest_bytes(raw_bytes: &[u8]) -> Result<String, UsfError> {
    let canonical = canonicalize_jcs_bytes(raw_bytes)?;
    Ok(sha256_digest(canonical.as_bytes()))
}

/// Calcula o digest `SHA-256` canônico (`NFC` + `RFC 8785 JCS`) de um valor serializável.
pub fn canonical_struct_digest<T: Serialize>(value: &T) -> Result<String, UsfError> {
    let canonical = canonicalize_struct(value)?;
    Ok(sha256_digest(canonical.as_bytes()))
}

/// Serializa um tipo `Serialize` para JSON canônico **RFC 8785 (JCS)** com `NFC`,
/// delegando a serialização JCS ao SSOT `usf_contracts::canon::canonical_jcs_string`.
pub fn canonicalize_struct<T: Serialize>(value: &T) -> Result<String, UsfError> {
    match canonical_jcs_string(value) {
        Ok(canonical) => Ok(canonical),
        Err(UsfContractError::NonNfcString { .. }) => {
            let raw = serde_json::to_string(value).map_err(|err| UsfError::Canonicalization {
                detail: err.to_string(),
            })?;
            canonicalize_jcs_str(&raw)
        }
        Err(err) => Err(map_contract_error(err)),
    }
}

/// Faz parsing estrito (`UTF-8` + `NFC` + sem chaves duplicadas + sem números não finitos)
/// e desserializa para um contrato fechado (`#[serde(deny_unknown_fields)]`).
pub fn parse_closed_json<T: DeserializeOwned>(raw_bytes: &[u8]) -> Result<T, UsfError> {
    let canonical = canonicalize_jcs_bytes(raw_bytes)?;
    serde_json::from_str(&canonical).map_err(|err| UsfError::SchemaValidation {
        detail: err.to_string(),
    })
}

fn map_contract_error(err: UsfContractError) -> UsfError {
    match err {
        UsfContractError::DuplicateJsonKey { key, .. } => UsfError::DuplicateKey { key },
        other => UsfError::Canonicalization {
            detail: other.to_string(),
        },
    }
}

/// Pré-processamento mínimo de compatibilidade fora de strings JSON:
/// - classifica literais não finitos (`NaN`, `-NaN`, `Infinity`, `-Infinity`) em
///   [`UsfError::NonFiniteNumber`] (fail-closed);
/// - normaliza o inteiro negativo `-0` para `0` conforme RFC 8785 §3.2.2.3 antes do
///   parsing estrito em `usf_contracts::canon::parse_strict_json_value`.
fn preprocess_jcs_input(src: &str) -> Result<String, UsfError> {
    let bytes = src.as_bytes();
    let mut out = String::with_capacity(src.len());
    let mut i = 0usize;
    let mut in_string = false;
    let mut escaped = false;

    while i < bytes.len() {
        let b = bytes[i];
        if in_string {
            if escaped {
                escaped = false;
            } else if b == b'\\' {
                escaped = true;
            } else if b == b'"' {
                in_string = false;
            }
            let ch = src[i..].chars().next().unwrap();
            out.push(ch);
            i += ch.len_utf8();
            continue;
        }

        if b == b'"' {
            in_string = true;
            out.push('"');
            i += 1;
            continue;
        }

        let rest = &src[i..];
        if rest.starts_with("NaN")
            || rest.starts_with("-NaN")
            || rest.starts_with("Infinity")
            || rest.starts_with("-Infinity")
        {
            return Err(UsfError::NonFiniteNumber {
                detail: format!("literal numérico não finito rejeitado na posição {i}"),
            });
        }

        if rest.starts_with("-0") {
            let next_byte = bytes.get(i + 2).copied();
            let is_standalone_neg_zero =
                !matches!(next_byte, Some(b'0'..=b'9' | b'.' | b'e' | b'E'));
            if is_standalone_neg_zero {
                out.push('0');
                i += 2;
                continue;
            }
        }

        let ch = rest.chars().next().unwrap();
        out.push(ch);
        i += ch.len_utf8();
    }

    Ok(out)
}

// =============================================================================
// ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1 — Contratos e Verificação Fail-Closed
// (`AOS-CBOR-C14N-1`, `COSE_Sign1` Ed25519 puro e `AOS-EFFECT-HASH-1`)
// =============================================================================

/// Identificador normativo do pacote de conformidade.
pub const AOS_CONFORMANCE_PACKAGE_VERSION: &str = "ARKHE-OS-CORE-CONFORMANCE-PACKAGE-v0.1";
/// Referência canônica do arquivo CDDL no pacote de conformidade.
pub const AOS_CDDL_REFERENCE_PATH: &str = "cddl/aos-core-v0.1.cddl";
/// Digest SHA-256 canônico do arquivo `docs/contracts/aos-core-v0.1.cddl`.
pub const AOS_CDDL_REFERENCE_SHA256: &str =
    "256f2b8b2afe6ff326b3b443f5cdafdbcd544a81273b2213b8dd09fd1b924a5a";
/// Perfil canônico de codificação CBOR determinística (RFC 8949 §4.2.1).
pub const AOS_CBOR_PROFILE: &str = "AOS-CBOR-C14N-1";
/// Algoritmo COSE para EdDSA (Ed25519 puro, RFC 9052 / RFC 8152).
pub const AOS_COSE_ALG_EDDSA: i64 = -8;
/// Contexto explícito de domínio FIPS 204 para envelopes aditivos `COSE_Sign1` híbridos/PQC.
pub const AOS_COSE_PQC_FIPS204_CONTEXT: &[u8] = b"ARKHE-AOS-AUTH-001-PQC-v1";
/// Tipo de conteúdo canônico do cabeçalho protegido COSE (`3`).
pub const AOS_COSE_CONTENT_TYPE: &str = "application/aos-capability+cbor";
/// External AAD canônico obrigatório para `AOS-AUTH-001` (reconciliado).
pub const AOS_COSE_EXTERNAL_AAD: &[u8] = b"ARKHE-AOS-AUTH-001-v1";
/// Representação hexadecimal exata do External AAD canônico.
pub const AOS_COSE_EXTERNAL_AAD_HEX: &str = "41524b48452d414f532d415554482d3030312d7631";
/// Valor legado do draft anterior, explicitamente revogado pela nota de reconciliação.
pub const AOS_COSE_LEGACY_DRAFT_AAD: &str = "AOS-AUTH-001/v1";
/// Perfil de hash chain do Effect Ledger (`AOS-EFFECT-001`).
pub const AOS_EFFECT_HASH_PROFILE: &str = "AOS-EFFECT-HASH-1";
/// Separador de domínio ASCII do hash chain do Effect Ledger.
pub const AOS_EFFECT_HASH_DOMAIN: &[u8] = b"ARKHE/AOS-EFFECT/RECORD/v1";
/// Chave inteira do campo `idempotency_scope` em `effect-record` (28 campos).
pub const AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE: i64 = 22;
/// Chave inteira do campo `record_digest` em `effect-record` (excluída do preimage).
pub const AOS_EFFECT_RECORD_KEY_RECORD_DIGEST: i64 = 28;
/// Limite padrão de tamanho CBOR validado antes de alocar memória (64 KiB).
pub const AOS_DEFAULT_MAX_CBOR_BYTES: usize = 65_536;
/// Profundidade máxima de aninhamento CBOR para evitar exaustão de pilha.
pub const AOS_MAX_CBOR_DEPTH: usize = 32;

/// Estados epistêmicos obrigatórios do pacote de conformidade (nunca promover automaticamente).
pub const AOS_EPISTEMIC_STATUS: &str = "GENERATED_LOCAL_NOT_INDEPENDENTLY_VERIFIED";
pub const AOS_EPISTEMIC_CDDL: &str = "SPECIFIED_DRAFT_NOT_COMPILED";
pub const AOS_EPISTEMIC_IMPLEMENTATION: &str = "NOT_AUTHORIZED";
pub const AOS_EPISTEMIC_FREEZE: &str = "NOT_AUTHORIZED";

/// Digests e tamanhos canônicos de referência (`auth-vector-manifest` e `effect-hash-chain-manifest`).
pub const AOS_REF_AUTH_CAPABILITY_PAYLOAD_BYTES: u64 = 319;
pub const AOS_REF_AUTH_CAPABILITY_PAYLOAD_SHA256: &str =
    "538fbabac2cd29252d3f0e56a52139609d43c3ddb154e36661e6db041f21412c";
pub const AOS_REF_AUTH_PROTECTED_HEADER_BYTES: u64 = 47;
pub const AOS_REF_AUTH_PROTECTED_HEADER_SHA256: &str =
    "f98562f7c9278504140530d1b87150b73ec872e80f25fcee6f830ea6d1187630";
pub const AOS_REF_AUTH_SIG_STRUCTURE_BYTES: u64 = 405;
pub const AOS_REF_AUTH_SIG_STRUCTURE_SHA256: &str =
    "df279b60ee3142e5af6f38b228f7a29600eed465992b1f6cfa7bf001ed11565b";
pub const AOS_REF_AUTH_COSE_SIGN1_BYTES: u64 = 439;
pub const AOS_REF_AUTH_COSE_SIGN1_SHA256: &str =
    "246e7880cae0a9ddc2afc84aee2511f771f3546faa83d7c14c9b38b0e508c265";
pub const AOS_REF_AUTH_SIGNATURE_HEX: &str =
    "1389872fe3136d2e073a015d05418b3307546869c9848811292842f48964664d3b89c12547d8c467c4abf44c6a9e94db4c5fb2144ec740490099922a81673703";
pub const AOS_REF_EFFECT_RECORD_001_SHA256: &str =
    "29a0ad27143513e5c8baace9f47a591a40d295cf60e773196f831da23ed992db";
pub const AOS_REF_EFFECT_RECORD_002_SHA256: &str =
    "768ea0ae104e679a196c26e41cb853eb2813747954342195e7198f622c2fcd13";

/// Taxonomia de erros *fail-closed* para conformidade `AOS-CORE-CONFORMANCE-PACKAGE-v0.1`.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AosConformanceError {
    #[error("ERR_AOS_MAX_SIZE_EXCEEDED: buffer de {actual} bytes excede o limite de {max} bytes")]
    MaxSizeExceeded { actual: usize, max: usize },

    #[error("ERR_AOS_MAX_DEPTH_EXCEEDED: profundidade CBOR excede limite de {max}")]
    MaxDepthExceeded { max: usize },

    #[error("ERR_AOS_TRUNCATED_INPUT: entrada CBOR truncada na posição {offset}")]
    TruncatedInput { offset: usize },

    #[error("ERR_AOS_TRAILING_BYTES: {remaining} byte(s) excedente(s) após o item CBOR raiz")]
    TrailingBytes { remaining: usize },

    #[error("ERR_AOS_INDEFINITE_LENGTH: codificação CBOR indefinite-length proibida na posição {offset}")]
    IndefiniteLengthForbidden { offset: usize },

    #[error("ERR_AOS_FLOAT_FORBIDDEN: número de ponto flutuante CBOR proibido em autoridade/estado/evidência na posição {offset}")]
    FloatForbidden { offset: usize },

    #[error("ERR_AOS_TAG_FORBIDDEN: tag CBOR ({tag}) proibida no perfil AOS-CBOR-C14N-1")]
    TagForbidden { tag: u64 },

    #[error(
        "ERR_AOS_NON_CANONICAL_INT: codificação não mínima de inteiro CBOR na posição {offset}"
    )]
    NonCanonicalInteger { offset: usize },

    #[error("ERR_AOS_UNSUPPORTED_SIMPLE: valor simples CBOR não permitido ({simple}) na posição {offset}")]
    UnsupportedSimpleValue { simple: u8, offset: usize },

    #[error("ERR_AOS_NON_INTEGER_MAP_KEY: chave de mapa não inteira rejeitada no perfil AOS-CBOR-C14N-1")]
    NonIntegerMapKey,

    #[error("ERR_AOS_DUPLICATE_MAP_KEY: chave de mapa inteira duplicada rejeitada ({key})")]
    DuplicateMapKey { key: i64 },

    #[error("ERR_AOS_UNSORTED_MAP_KEYS: chaves de mapa fora da ordem determinística RFC 8949 (chave {key})")]
    UnsortedMapKeys { key: i64 },

    #[error("ERR_AOS_UNKNOWN_FIELD: campo desconhecido rejeitado ({context}, chave {key})")]
    UnknownField { context: String, key: i64 },

    #[error("ERR_AOS_INVALID_UTF8: string CBOR não é UTF-8 válido: {detail}")]
    InvalidUtf8 { detail: String },

    #[error(
        "ERR_AOS_ROUND_TRIP_MISMATCH: reserialização determinística diverge dos bytes originais"
    )]
    RoundTripMismatch,

    #[error("ERR_AOS_INVALID_COSE_ENVELOPE: envelope COSE_Sign1 inválido: {detail}")]
    InvalidCoseEnvelope { detail: String },

    #[error("ERR_AOS_INVALID_PROTECTED_HEADER: cabeçalho protegido COSE inválido: {detail}")]
    InvalidProtectedHeader { detail: String },

    #[error("ERR_AOS_PQC_POLICY_VIOLATION: violação fail-closed da política PQC: {detail}")]
    PqcPolicyViolation { detail: String },

    #[error("ERR_AOS_INVALID_VERIFYING_KEY: chave pública Ed25519 inválida: {detail}")]
    InvalidVerifyingKey { detail: String },

    #[error("ERR_AOS_INVALID_SIGNATURE: assinatura Ed25519 rejeitada: {detail}")]
    InvalidSignature { detail: String },

    #[error("ERR_AOS_HASH_CHAIN_MISMATCH: violação do hash chain AOS-EFFECT-HASH-1: {detail}")]
    HashChainMismatch { detail: String },

    #[error("ERR_AOS_CDDL_CONTRACT_INCOMPLETE: contrato CDDL incompleto: {detail}")]
    CddlContractIncomplete { detail: String },

    #[error("ERR_AOS_REFERENCE_MANIFEST_MISMATCH: manifesto de referência divergente: {detail}")]
    ReferenceManifestMismatch { detail: String },
}

/// Árvore de valores CBOR determinística (`AOS-CBOR-C14N-1`), deliberadamente sem floats.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AosCborValue {
    /// Inteiro com sinal suportado pelo perfil determinístico (`i64` ou `u64` via `i128`).
    Int(i128),
    /// Sequência de bytes (`bstr`), obrigatória para `id128` (16B) e `digest256` (32B).
    Bytes(Vec<u8>),
    /// Texto UTF-8 (`tstr`).
    Text(String),
    /// Array CBOR de tamanho definido.
    Array(Vec<AosCborValue>),
    /// Mapa CBOR com chaves exclusivamente inteiras (`i64`) ordenadas deterministicamente.
    Map(Vec<(i64, AosCborValue)>),
    /// Booleano CBOR (`false` / `true`).
    Bool(bool),
    /// Nulo CBOR (`null`).
    Null,
}

/// Contrato de serialização e desserialização CBOR determinística (`AOS-CBOR-C14N-1`).
pub trait DeterministicCbor: Sized {
    /// Codifica o valor em bytes CBOR estritamente determinísticos (RFC 8949 §4.2.1).
    fn encode_det_cbor(&self) -> Result<Vec<u8>, AosConformanceError>;

    /// Decodifica bytes CBOR validando tamanho máximo antes de alocar e igualdade
    /// byte-a-byte na reserialização.
    fn decode_det_cbor(bytes: &[u8], max_bytes: usize) -> Result<Self, AosConformanceError>;
}

impl DeterministicCbor for AosCborValue {
    fn encode_det_cbor(&self) -> Result<Vec<u8>, AosConformanceError> {
        let mut out = Vec::new();
        encode_cbor_value(self, &mut out, 0)?;
        Ok(out)
    }

    fn decode_det_cbor(bytes: &[u8], max_bytes: usize) -> Result<Self, AosConformanceError> {
        if bytes.len() > max_bytes {
            return Err(AosConformanceError::MaxSizeExceeded {
                actual: bytes.len(),
                max: max_bytes,
            });
        }
        let mut cursor = 0usize;
        let value = decode_cbor_value(bytes, &mut cursor, 0)?;
        if cursor != bytes.len() {
            return Err(AosConformanceError::TrailingBytes {
                remaining: bytes.len() - cursor,
            });
        }
        let reencoded = value.encode_det_cbor()?;
        if reencoded != bytes {
            return Err(AosConformanceError::RoundTripMismatch);
        }
        Ok(value)
    }
}

/// Cabeçalho protegido canônico de um envelope `COSE_Sign1` (`AOS-AUTH-001`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AosCoseProtectedHeader {
    pub alg: i64,
    pub content_type: String,
    pub kid: Vec<u8>,
}

/// Envelope `COSE_Sign1` sem tag externa conforme RFC 9052 e `AOS-AUTH-001`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AosCoseSign1Envelope {
    pub protected_raw: Vec<u8>,
    pub protected_header: AosCoseProtectedHeader,
    pub payload_raw: Vec<u8>,
    pub signature: [u8; 64],
}

/// Contrato de verificação `COSE_Sign1` Ed25519 puro (`AOS-AUTH-001`).
pub trait AosCoseSign1Verifier {
    /// Constrói a `Sig_structure` canônica em `DetCBOR` para o envelope e `external_aad`.
    fn build_sig_structure(&self, external_aad: &[u8]) -> Result<Vec<u8>, AosConformanceError>;

    /// Verifica a assinatura Ed25519 pura (sem pré-hash SHA-256 adicional) usando o
    /// External AAD obrigatório `ARKHE-AOS-AUTH-001-v1`.
    fn verify_ed25519(&self, verifying_key_bytes: &[u8; 32]) -> Result<(), AosConformanceError>;

    /// Verifica a assinatura Ed25519 pura com um External AAD explícito (útil para
    /// testes negativos comprovando rejeição do draft legado `AOS-AUTH-001/v1`).
    fn verify_ed25519_with_aad(
        &self,
        verifying_key_bytes: &[u8; 32],
        external_aad: &[u8],
    ) -> Result<(), AosConformanceError>;
}

impl DeterministicCbor for AosCoseSign1Envelope {
    fn encode_det_cbor(&self) -> Result<Vec<u8>, AosConformanceError> {
        let envelope = AosCborValue::Array(vec![
            AosCborValue::Bytes(self.protected_raw.clone()),
            AosCborValue::Map(Vec::new()),
            AosCborValue::Bytes(self.payload_raw.clone()),
            AosCborValue::Bytes(self.signature.to_vec()),
        ]);
        envelope.encode_det_cbor()
    }

    fn decode_det_cbor(bytes: &[u8], max_bytes: usize) -> Result<Self, AosConformanceError> {
        let root = AosCborValue::decode_det_cbor(bytes, max_bytes)?;
        let AosCborValue::Array(items) = root else {
            return Err(AosConformanceError::InvalidCoseEnvelope {
                detail: "COSE_Sign1 deve ser um array CBOR de 4 elementos sem tag externa"
                    .to_string(),
            });
        };
        if items.len() != 4 {
            return Err(AosConformanceError::InvalidCoseEnvelope {
                detail: format!("COSE_Sign1 exige 4 elementos, recebido {}", items.len()),
            });
        }
        let mut iter = items.into_iter();
        let protected_raw = match iter.next() {
            Some(AosCborValue::Bytes(b)) => b,
            _ => {
                return Err(AosConformanceError::InvalidCoseEnvelope {
                    detail: "elemento 0 (protected) deve ser bstr".to_string(),
                });
            }
        };
        match iter.next() {
            Some(AosCborValue::Map(unprotected)) if unprotected.is_empty() => {}
            _ => {
                return Err(AosConformanceError::InvalidCoseEnvelope {
                    detail: "elemento 1 (unprotected) deve ser o mapa vazio {}".to_string(),
                });
            }
        }
        let payload_raw = match iter.next() {
            Some(AosCborValue::Bytes(b)) => b,
            _ => {
                return Err(AosConformanceError::InvalidCoseEnvelope {
                    detail: "elemento 2 (payload) deve ser bstr".to_string(),
                });
            }
        };
        let sig_vec = match iter.next() {
            Some(AosCborValue::Bytes(b)) => b,
            _ => {
                return Err(AosConformanceError::InvalidCoseEnvelope {
                    detail: "elemento 3 (signature) deve ser bstr de 64 bytes".to_string(),
                });
            }
        };
        let signature: [u8; 64] =
            sig_vec
                .try_into()
                .map_err(|_| AosConformanceError::InvalidCoseEnvelope {
                    detail: "assinatura Ed25519 deve ter exatamente 64 bytes".to_string(),
                })?;

        let protected_header = parse_aos_cose_protected_header(&protected_raw, max_bytes)?;
        // O payload encapsulado também deve respeitar estritamente AOS-CBOR-C14N-1.
        let _ = AosCborValue::decode_det_cbor(&payload_raw, max_bytes)?;

        Ok(Self {
            protected_raw,
            protected_header,
            payload_raw,
            signature,
        })
    }
}

impl AosCoseSign1Verifier for AosCoseSign1Envelope {
    fn build_sig_structure(&self, external_aad: &[u8]) -> Result<Vec<u8>, AosConformanceError> {
        let sig_structure = AosCborValue::Array(vec![
            AosCborValue::Text("Signature1".to_string()),
            AosCborValue::Bytes(self.protected_raw.clone()),
            AosCborValue::Bytes(external_aad.to_vec()),
            AosCborValue::Bytes(self.payload_raw.clone()),
        ]);
        sig_structure.encode_det_cbor()
    }

    fn verify_ed25519(&self, verifying_key_bytes: &[u8; 32]) -> Result<(), AosConformanceError> {
        self.verify_ed25519_with_aad(verifying_key_bytes, AOS_COSE_EXTERNAL_AAD)
    }

    fn verify_ed25519_with_aad(
        &self,
        verifying_key_bytes: &[u8; 32],
        external_aad: &[u8],
    ) -> Result<(), AosConformanceError> {
        let sig_structure = self.build_sig_structure(external_aad)?;
        let verifying_key =
            ed25519_dalek::VerifyingKey::from_bytes(verifying_key_bytes).map_err(|err| {
                AosConformanceError::InvalidVerifyingKey {
                    detail: err.to_string(),
                }
            })?;
        let signature = ed25519_dalek::Signature::from_bytes(&self.signature);
        verifying_key
            .verify_strict(&sig_structure, &signature)
            .map_err(|err| AosConformanceError::InvalidSignature {
                detail: err.to_string(),
            })
    }
}

/// Assina deterministicamente um payload `AOS-CBOR-C14N-1` em um envelope `COSE_Sign1`
/// sem tag externa usando Ed25519 puro sobre `Sig_structure` e External AAD canônico.
pub fn sign_aos_cose_sign1(
    signing_key_seed: &[u8; 32],
    kid: &[u8],
    payload_det_cbor: &[u8],
) -> Result<AosCoseSign1Envelope, AosConformanceError> {
    use ed25519_dalek::{Signer, SigningKey};

    if kid.is_empty() || kid.len() > 64 {
        return Err(AosConformanceError::InvalidProtectedHeader {
            detail: "kid deve ter entre 1 e 64 bytes".to_string(),
        });
    }
    let _ = AosCborValue::decode_det_cbor(payload_det_cbor, AOS_DEFAULT_MAX_CBOR_BYTES)?;

    let protected_map = AosCborValue::Map(vec![
        (1, AosCborValue::Int(i128::from(AOS_COSE_ALG_EDDSA))),
        (3, AosCborValue::Text(AOS_COSE_CONTENT_TYPE.to_string())),
        (4, AosCborValue::Bytes(kid.to_vec())),
    ]);
    let protected_raw = protected_map.encode_det_cbor()?;

    let mut envelope = AosCoseSign1Envelope {
        protected_raw,
        protected_header: AosCoseProtectedHeader {
            alg: AOS_COSE_ALG_EDDSA,
            content_type: AOS_COSE_CONTENT_TYPE.to_string(),
            kid: kid.to_vec(),
        },
        payload_raw: payload_det_cbor.to_vec(),
        signature: [0u8; 64],
    };
    let sig_structure = envelope.build_sig_structure(AOS_COSE_EXTERNAL_AAD)?;
    let signing_key = SigningKey::from_bytes(signing_key_seed);
    let sig = signing_key.sign(&sig_structure);
    envelope.signature = sig.to_bytes();
    Ok(envelope)
}

/// Envelope aditivo pós-quântico sobre `AosCoseSign1Envelope`, preservando integralmente
/// o formato congelado Gate G0 (`AOS-AUTH-001` / `AOS-CBOR-C14N-1`) e vinculando o pacote
/// `PqcSignatureBundle` (`Ed25519Legacy`, `HybridEd25519MlDsa65` ou `MlDsa65`) sobre o
/// mesmo `Sig_structure` canônico.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AosPqcCoseSign1Envelope {
    /// Envelope base `COSE_Sign1` compatível com o Gate G0.
    pub base: AosCoseSign1Envelope,
    /// Pacote de assinatura PQC/híbrida ou legada associado ao `Sig_structure` canônico.
    pub pqc_signature: PqcSignatureBundle,
}

impl AosPqcCoseSign1Envelope {
    /// Encapsula um envelope histórico Gate G0 (`Ed25519` puro) para verificação retrocompatível
    /// sob política [`PqcPolicyMode::LegacyCompatible`].
    #[must_use]
    pub fn from_legacy_g0(base: AosCoseSign1Envelope, ed25519_public_key: [u8; 32]) -> Self {
        let pqc_signature = PqcSignatureBundle {
            profile: PqcSignatureProfile::Ed25519Legacy,
            fips204_context: None,
            ed25519_public_key: Some(ed25519_public_key),
            ed25519_signature: Some(base.signature.to_vec()),
            ml_dsa_65_public_key: None,
            ml_dsa_65_signature: None,
        };
        Self {
            base,
            pqc_signature,
        }
    }

    /// Verifica *fail-closed* o envelope `COSE_Sign1` aditivo sob `policy` usando o
    /// External AAD canônico [`AOS_COSE_EXTERNAL_AAD`].
    pub fn verify_with_policy(&self, policy: PqcPolicyMode) -> Result<(), AosConformanceError> {
        self.verify_with_policy_and_aad(policy, AOS_COSE_EXTERNAL_AAD)
    }

    /// Verifica *fail-closed* o envelope `COSE_Sign1` aditivo sob `policy` e `external_aad`:
    /// - Rejeita `Ed25519Legacy` em `PqcStrictPost2028` (`PqcPolicyViolation`).
    /// - Exige ambas as assinaturas válidas (`Ed25519` e `ML-DSA-65`) em `HybridEd25519MlDsa65`,
    ///   incluindo consistência estrita entre `base.signature` e `pqc_signature.ed25519_signature`.
    pub fn verify_with_policy_and_aad(
        &self,
        policy: PqcPolicyMode,
        external_aad: &[u8],
    ) -> Result<(), AosConformanceError> {
        let sig_structure = self.base.build_sig_structure(external_aad)?;
        verify_with_policy(
            &self.pqc_signature,
            policy,
            &sig_structure,
            AOS_COSE_PQC_FIPS204_CONTEXT,
        )
        .map_err(|err| match err {
            arkhe_os_core::pqc::PqcError::Ed25519LegacyDisallowedPost2028 { .. }
            | arkhe_os_core::pqc::PqcError::EmptyFips204Context
            | arkhe_os_core::pqc::PqcError::ContextTooLong { .. }
            | arkhe_os_core::pqc::PqcError::Fips204ContextMismatch => {
                AosConformanceError::PqcPolicyViolation {
                    detail: err.to_string(),
                }
            }
            other => AosConformanceError::InvalidSignature {
                detail: other.to_string(),
            },
        })?;

        if matches!(
            self.pqc_signature.profile,
            PqcSignatureProfile::Ed25519Legacy | PqcSignatureProfile::HybridEd25519MlDsa65
        ) {
            if self.pqc_signature.ed25519_signature.as_deref()
                != Some(self.base.signature.as_slice())
            {
                return Err(AosConformanceError::InvalidSignature {
                    detail: "divergência entre assinatura Ed25519 do envelope base COSE_Sign1 e pacote PQC".to_string(),
                });
            }
            let ed_pk = self.pqc_signature.ed25519_public_key.ok_or_else(|| {
                AosConformanceError::InvalidVerifyingKey {
                    detail: "chave pública Ed25519 ausente no pacote PQC".to_string(),
                }
            })?;
            self.base.verify_ed25519_with_aad(&ed_pk, external_aad)?;
        }

        Ok(())
    }
}

/// Assina deterministicamente um payload `AOS-CBOR-C14N-1` em um envelope aditivo
/// [`AosPqcCoseSign1Envelope`] sobre o `Sig_structure` canônico com External AAD
/// [`AOS_COSE_EXTERNAL_AAD`] e contexto FIPS 204 [`AOS_COSE_PQC_FIPS204_CONTEXT`].
///
/// Mantém intacto o caminho Gate G0 ([`sign_aos_cose_sign1`]) e impõe rejeição *fail-closed*
/// para `Ed25519Legacy` sob [`PqcPolicyMode::PqcStrictPost2028`].
pub fn sign_aos_cose_sign1_pqc(
    profile: PqcSignatureProfile,
    policy: PqcPolicyMode,
    ed25519_seed: Option<&[u8; 32]>,
    ml_dsa_65_seed: Option<&[u8; 32]>,
    kid: &[u8],
    payload_det_cbor: &[u8],
) -> Result<AosPqcCoseSign1Envelope, AosConformanceError> {
    if kid.is_empty() || kid.len() > 64 {
        return Err(AosConformanceError::InvalidProtectedHeader {
            detail: "kid deve ter entre 1 e 64 bytes".to_string(),
        });
    }
    let _ = AosCborValue::decode_det_cbor(payload_det_cbor, AOS_DEFAULT_MAX_CBOR_BYTES)?;

    let protected_map = AosCborValue::Map(vec![
        (1, AosCborValue::Int(i128::from(AOS_COSE_ALG_EDDSA))),
        (3, AosCborValue::Text(AOS_COSE_CONTENT_TYPE.to_string())),
        (4, AosCborValue::Bytes(kid.to_vec())),
    ]);
    let protected_raw = protected_map.encode_det_cbor()?;

    let mut base = AosCoseSign1Envelope {
        protected_raw,
        protected_header: AosCoseProtectedHeader {
            alg: AOS_COSE_ALG_EDDSA,
            content_type: AOS_COSE_CONTENT_TYPE.to_string(),
            kid: kid.to_vec(),
        },
        payload_raw: payload_det_cbor.to_vec(),
        signature: [0u8; 64],
    };
    let sig_structure = base.build_sig_structure(AOS_COSE_EXTERNAL_AAD)?;
    let pqc_signature = sign_with_profile(
        profile,
        policy,
        &sig_structure,
        Some(AOS_COSE_PQC_FIPS204_CONTEXT),
        ed25519_seed,
        ml_dsa_65_seed,
    )
    .map_err(|err| match err {
        arkhe_os_core::pqc::PqcError::Ed25519LegacyDisallowedPost2028 { .. }
        | arkhe_os_core::pqc::PqcError::EmptyFips204Context
        | arkhe_os_core::pqc::PqcError::ContextTooLong { .. } => {
            AosConformanceError::PqcPolicyViolation {
                detail: err.to_string(),
            }
        }
        other => AosConformanceError::InvalidSignature {
            detail: other.to_string(),
        },
    })?;

    if let Some(ed_sig) = &pqc_signature.ed25519_signature {
        let sig_arr: [u8; 64] =
            ed_sig
                .as_slice()
                .try_into()
                .map_err(|_| AosConformanceError::InvalidSignature {
                    detail: "assinatura Ed25519 produzida deve ter 64 bytes".to_string(),
                })?;
        base.signature = sig_arr;
    }

    Ok(AosPqcCoseSign1Envelope {
        base,
        pqc_signature,
    })
}

/// Calcula o hash canônico de registro do Effect Ledger (`AOS-EFFECT-HASH-1`):
/// `SHA256(ASCII("ARKHE/AOS-EFFECT/RECORD/v1") || 0x00 || DetCBOR(R_n sem chave 28))`.
///
/// Caso o mapa `effect-record` já contenha a chave `28` (`record_digest`), ela é
/// excluída do preimage conforme a especificação canônica.
pub fn compute_aos_effect_record_hash(
    record_det_cbor: &[u8],
) -> Result<[u8; 32], AosConformanceError> {
    use sha2::{Digest, Sha256};

    let decoded = AosCborValue::decode_det_cbor(record_det_cbor, AOS_DEFAULT_MAX_CBOR_BYTES)?;
    let preimage_bytes = match decoded {
        AosCborValue::Map(entries) => {
            if entries
                .iter()
                .any(|(k, _)| *k == AOS_EFFECT_RECORD_KEY_RECORD_DIGEST)
            {
                let without_digest: Vec<(i64, AosCborValue)> = entries
                    .into_iter()
                    .filter(|(k, _)| *k != AOS_EFFECT_RECORD_KEY_RECORD_DIGEST)
                    .collect();
                AosCborValue::Map(without_digest).encode_det_cbor()?
            } else {
                record_det_cbor.to_vec()
            }
        }
        _ => {
            return Err(AosConformanceError::HashChainMismatch {
                detail: "effect-record deve ser um mapa CBOR de chaves inteiras".to_string(),
            });
        }
    };

    let mut hasher = Sha256::new();
    hasher.update(AOS_EFFECT_HASH_DOMAIN);
    hasher.update([0x00u8]);
    hasher.update(&preimage_bytes);
    let digest = hasher.finalize();
    let mut out = [0u8; 32];
    out.copy_from_slice(&digest);
    Ok(out)
}

/// Verifica um elo do hash chain do Effect Ledger (`AOS-EFFECT-HASH-1`) sobre
/// `effect-record`, garantindo:
/// - campo `5` (`previous_record_digest`) == `expected_previous_hash`;
/// - campo `22` (`idempotency_scope`) presente como mapa CBOR com as 5 chaves (`1..=5`);
/// - campo `28` (`record_digest`), quando presente, == `expected_record_hash` e
///   excluído do preimage;
/// - digest computado == `expected_record_hash`.
pub fn verify_aos_effect_hash_chain_link(
    record_det_cbor: &[u8],
    expected_previous_hash: &[u8; 32],
    expected_record_hash: &[u8; 32],
) -> Result<[u8; 32], AosConformanceError> {
    let decoded = AosCborValue::decode_det_cbor(record_det_cbor, AOS_DEFAULT_MAX_CBOR_BYTES)?;
    let AosCborValue::Map(entries) = decoded else {
        return Err(AosConformanceError::HashChainMismatch {
            detail: "effect-record deve ser um mapa CBOR de chaves inteiras".to_string(),
        });
    };
    let prev_bytes = entries
        .iter()
        .find(|(k, _)| *k == 5)
        .and_then(|(_, v)| match v {
            AosCborValue::Bytes(b) => Some(b.as_slice()),
            _ => None,
        })
        .ok_or_else(|| AosConformanceError::HashChainMismatch {
            detail: "campo 5 (previous_record_digest) ausente ou não é bstr".to_string(),
        })?;
    if prev_bytes != expected_previous_hash {
        return Err(AosConformanceError::HashChainMismatch {
            detail: format!(
                "previous_record_digest divergente: esperado {}, recebido {}",
                hex::encode(expected_previous_hash),
                hex::encode(prev_bytes)
            ),
        });
    }

    let idempotency_entries = entries
        .iter()
        .find(|(k, _)| *k == AOS_EFFECT_RECORD_KEY_IDEMPOTENCY_SCOPE)
        .and_then(|(_, v)| match v {
            AosCborValue::Map(m) => Some(m.as_slice()),
            _ => None,
        })
        .ok_or_else(|| AosConformanceError::HashChainMismatch {
            detail: "campo 22 (idempotency_scope) ausente ou não é mapa CBOR".to_string(),
        })?;
    let idempotency_keys: Vec<i64> = idempotency_entries.iter().map(|(k, _)| *k).collect();
    if idempotency_keys != [1, 2, 3, 4, 5] {
        return Err(AosConformanceError::HashChainMismatch {
            detail: format!(
                "campo 22 (idempotency_scope) deve conter exatamente as chaves [1, 2, 3, 4, 5], recebido {idempotency_keys:?}"
            ),
        });
    }

    if let Some((_, embedded_val)) = entries
        .iter()
        .find(|(k, _)| *k == AOS_EFFECT_RECORD_KEY_RECORD_DIGEST)
    {
        let AosCborValue::Bytes(embedded_bytes) = embedded_val else {
            return Err(AosConformanceError::HashChainMismatch {
                detail: "campo 28 (record_digest) deve ser bstr de 32 bytes".to_string(),
            });
        };
        if embedded_bytes.as_slice() != expected_record_hash {
            return Err(AosConformanceError::HashChainMismatch {
                detail: format!(
                    "campo 28 (record_digest) embutido diverge do esperado: esperado {}, recebido {}",
                    hex::encode(expected_record_hash),
                    hex::encode(embedded_bytes)
                ),
            });
        }
    }

    let computed = compute_aos_effect_record_hash(record_det_cbor)?;
    if &computed != expected_record_hash {
        return Err(AosConformanceError::HashChainMismatch {
            detail: format!(
                "record_digest divergente: esperado {}, computado {}",
                hex::encode(expected_record_hash),
                hex::encode(computed)
            ),
        });
    }
    Ok(computed)
}

/// Regra CDDL canônica alvo em `docs/contracts/aos-core-v0.1.cddl` para validação estrutural.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum AosCddlRuleKind {
    AosCoseSign1,
    CapabilityPayload,
    RevocationSnapshot,
    EffectRecord,
    EffectCheckpoint,
    ExternalStatusQuery,
    ExternalStatusResponse,
    FixtureEnvelope,
}

impl AosCddlRuleKind {
    /// Converte o nome normativo da regra CDDL em [`AosCddlRuleKind`].
    pub fn from_rule_name(name: &str) -> Result<Self, AosConformanceError> {
        match name {
            "aos-cose-sign1" => Ok(Self::AosCoseSign1),
            "capability-payload" => Ok(Self::CapabilityPayload),
            "revocation-snapshot" => Ok(Self::RevocationSnapshot),
            "effect-record" => Ok(Self::EffectRecord),
            "effect-checkpoint" => Ok(Self::EffectCheckpoint),
            "external-status-query" => Ok(Self::ExternalStatusQuery),
            "external-status-response" => Ok(Self::ExternalStatusResponse),
            "fixture-envelope" => Ok(Self::FixtureEnvelope),
            other => Err(AosConformanceError::CddlContractIncomplete {
                detail: format!("regra CDDL desconhecida: '{other}'"),
            }),
        }
    }
}

/// Relatório estruturado de verificação de uma fixture binária CBOR/COSE.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AosFixtureVerificationReport {
    pub fixture_id: String,
    pub cddl_sha256_matches: bool,
    pub det_cbor_valid: bool,
    pub cddl_rule_valid: bool,
    pub ed25519_verified: Option<bool>,
}

/// Contrato do verificador independente de conformidade Gate G0 (`CP-AC01..AC10`).
pub trait AosIndependentConformanceVerifier {
    /// Identificador normativo do verificador (ex.: `rust-arkhe-usf-cddl+ed25519-dalek`).
    fn verifier_id(&self) -> &'static str;

    /// Valida o SHA-256 exato e a estrutura sintática/semântica da gramática CDDL.
    fn verify_cddl_grammar(&self, cddl_bytes: &[u8]) -> Result<String, AosConformanceError>;

    /// Valida bytes CBOR determinísticos (`AOS-CBOR-C14N-1`) contra uma regra CDDL canônica.
    fn verify_cbor_rule(
        &self,
        cbor_bytes: &[u8],
        rule: AosCddlRuleKind,
    ) -> Result<(), AosConformanceError>;

    /// Verifica assinatura `COSE_Sign1` Ed25519 puro (`alg = -8`, AAD `ARKHE-AOS-AUTH-001-v1`).
    fn verify_cose_sign1_ed25519(
        &self,
        cose_bytes: &[u8],
        verifying_key_bytes: &[u8; 32],
    ) -> Result<(), AosConformanceError>;
}

/// Verifica que o SHA-256 real de `docs/contracts/aos-core-v0.1.cddl` coincide
/// byte-a-byte com [`AOS_CDDL_REFERENCE_SHA256`].
pub fn verify_aos_cddl_sha256(cddl_bytes: &[u8]) -> Result<String, AosConformanceError> {
    let actual = sha256_bytes_hex(cddl_bytes);
    if actual != AOS_CDDL_REFERENCE_SHA256 {
        return Err(AosConformanceError::ReferenceManifestMismatch {
            detail: format!(
                "cddl_sha256 divergente: esperado '{AOS_CDDL_REFERENCE_SHA256}', calculado '{actual}'"
            ),
        });
    }
    Ok(actual)
}

/// Valida bytes CBOR determinísticos contra uma regra CDDL canônica de `aos-core-v0.1.cddl`.
pub fn validate_aos_cbor_against_cddl_rule(
    cbor_bytes: &[u8],
    rule: AosCddlRuleKind,
) -> Result<(), AosConformanceError> {
    let val = AosCborValue::decode_det_cbor(cbor_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)?;
    match rule {
        AosCddlRuleKind::AosCoseSign1 => {
            let env =
                AosCoseSign1Envelope::decode_det_cbor(cbor_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)?;
            validate_aos_cbor_against_cddl_rule(
                &env.payload_raw,
                AosCddlRuleKind::CapabilityPayload,
            )
        }
        AosCddlRuleKind::CapabilityPayload => validate_capability_payload_value(&val),
        AosCddlRuleKind::RevocationSnapshot => validate_revocation_snapshot_value(&val),
        AosCddlRuleKind::EffectRecord => validate_effect_record_value(&val),
        AosCddlRuleKind::EffectCheckpoint => validate_effect_checkpoint_value(&val),
        AosCddlRuleKind::ExternalStatusQuery => validate_external_status_query_value(&val),
        AosCddlRuleKind::ExternalStatusResponse => validate_external_status_response_value(&val),
        AosCddlRuleKind::FixtureEnvelope => validate_fixture_envelope_value(&val),
    }
}

/// Implementação Rust do verificador independente de conformidade Gate G0
/// (Validador CDDL #1 + Biblioteca Ed25519 #1 `ed25519-dalek`).
#[derive(Debug, Default, Clone, Copy)]
pub struct RustAosConformanceVerifier;

impl AosIndependentConformanceVerifier for RustAosConformanceVerifier {
    fn verifier_id(&self) -> &'static str {
        "rust-arkhe-usf-cddl+ed25519-dalek"
    }

    fn verify_cddl_grammar(&self, cddl_bytes: &[u8]) -> Result<String, AosConformanceError> {
        let digest = verify_aos_cddl_sha256(cddl_bytes)?;
        let cddl_text =
            std::str::from_utf8(cddl_bytes).map_err(|err| AosConformanceError::InvalidUtf8 {
                detail: err.to_string(),
            })?;
        validate_aos_cddl_contract(cddl_text)?;
        Ok(digest)
    }

    fn verify_cbor_rule(
        &self,
        cbor_bytes: &[u8],
        rule: AosCddlRuleKind,
    ) -> Result<(), AosConformanceError> {
        validate_aos_cbor_against_cddl_rule(cbor_bytes, rule)
    }

    fn verify_cose_sign1_ed25519(
        &self,
        cose_bytes: &[u8],
        verifying_key_bytes: &[u8; 32],
    ) -> Result<(), AosConformanceError> {
        let env = AosCoseSign1Envelope::decode_det_cbor(cose_bytes, AOS_DEFAULT_MAX_CBOR_BYTES)?;
        env.verify_ed25519(verifying_key_bytes)
    }
}

fn cddl_err(detail: impl Into<String>) -> AosConformanceError {
    AosConformanceError::CddlContractIncomplete {
        detail: detail.into(),
    }
}

fn expect_map<'a>(
    val: &'a AosCborValue,
    ctx: &str,
) -> Result<&'a [(i64, AosCborValue)], AosConformanceError> {
    match val {
        AosCborValue::Map(entries) => Ok(entries.as_slice()),
        _ => Err(cddl_err(format!(
            "{ctx}: esperado mapa CBOR de chaves inteiras"
        ))),
    }
}

fn find_key(entries: &[(i64, AosCborValue)], key: i64) -> Option<&AosCborValue> {
    entries.iter().find(|(k, _)| *k == key).map(|(_, v)| v)
}

fn ensure_keys_in_set(
    entries: &[(i64, AosCborValue)],
    allowed: &[i64],
    required: &[i64],
    ctx: &str,
) -> Result<(), AosConformanceError> {
    for (k, _) in entries {
        if !allowed.contains(k) {
            return Err(AosConformanceError::UnknownField {
                context: ctx.to_string(),
                key: *k,
            });
        }
    }
    for req in required {
        if find_key(entries, *req).is_none() {
            return Err(cddl_err(format!("{ctx}: campo obrigatório {req} ausente")));
        }
    }
    Ok(())
}

fn expect_uint(v: &AosCborValue, ctx: &str) -> Result<u64, AosConformanceError> {
    match v {
        AosCborValue::Int(n) if *n >= 0 => {
            u64::try_from(*n).map_err(|_| cddl_err(format!("{ctx}: uint fora de faixa")))
        }
        _ => Err(cddl_err(format!("{ctx}: esperado uint"))),
    }
}

fn expect_bstr_len(v: &AosCborValue, exact: usize, ctx: &str) -> Result<(), AosConformanceError> {
    match v {
        AosCborValue::Bytes(b) if b.len() == exact => Ok(()),
        _ => Err(cddl_err(format!("{ctx}: esperado bstr de {exact} bytes"))),
    }
}

fn expect_bstr_range(
    v: &AosCborValue,
    min: usize,
    max: usize,
    ctx: &str,
) -> Result<(), AosConformanceError> {
    match v {
        AosCborValue::Bytes(b) if b.len() >= min && b.len() <= max => Ok(()),
        _ => Err(cddl_err(format!(
            "{ctx}: esperado bstr de {min}..={max} bytes"
        ))),
    }
}

fn expect_tstr_range(
    v: &AosCborValue,
    min: usize,
    max: usize,
    ctx: &str,
) -> Result<(), AosConformanceError> {
    match v {
        AosCborValue::Text(s) if s.len() >= min && s.len() <= max => Ok(()),
        _ => Err(cddl_err(format!(
            "{ctx}: esperado tstr de {min}..={max} bytes"
        ))),
    }
}

fn expect_bool(v: &AosCborValue, ctx: &str) -> Result<(), AosConformanceError> {
    match v {
        AosCborValue::Bool(_) => Ok(()),
        _ => Err(cddl_err(format!("{ctx}: esperado bool"))),
    }
}

fn validate_idempotency_scope_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "idempotency-scope")?;
    ensure_keys_in_set(m, &[1, 2, 3, 4, 5], &[1, 2, 3, 4, 5], "idempotency-scope")?;
    expect_bstr_len(find_key(m, 1).unwrap(), 16, "idempotency-scope.1")?;
    expect_tstr_range(find_key(m, 2).unwrap(), 1, 128, "idempotency-scope.2")?;
    expect_tstr_range(find_key(m, 3).unwrap(), 1, 128, "idempotency-scope.3")?;
    expect_bstr_range(find_key(m, 4).unwrap(), 1, 64, "idempotency-scope.4")?;
    expect_tstr_range(find_key(m, 5).unwrap(), 1, 128, "idempotency-scope.5")?;
    Ok(())
}

fn validate_resource_scope_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "resource-scope")?;
    ensure_keys_in_set(
        m,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9],
        &[1, 2, 3, 4, 8, 9],
        "resource-scope",
    )?;
    expect_tstr_range(find_key(m, 1).unwrap(), 1, 128, "resource-scope.1")?;
    expect_tstr_range(find_key(m, 2).unwrap(), 1, 512, "resource-scope.2")?;
    match find_key(m, 3).unwrap() {
        AosCborValue::Array(actions) if !actions.is_empty() => {
            for act in actions {
                expect_tstr_range(act, 1, 128, "resource-scope.3[]")?;
            }
        }
        _ => return Err(cddl_err("resource-scope.3: esperado [+ short-tstr]")),
    }
    expect_bool(find_key(m, 4).unwrap(), "resource-scope.4")?;
    if let Some(v) = find_key(m, 5) {
        let _ = expect_uint(v, "resource-scope.5")?;
    }
    if let Some(v) = find_key(m, 6) {
        let _ = expect_uint(v, "resource-scope.6")?;
    }
    if let Some(v) = find_key(m, 7) {
        expect_bstr_len(v, 32, "resource-scope.7")?;
    }
    expect_bstr_len(find_key(m, 8).unwrap(), 16, "resource-scope.8")?;
    let _ = expect_uint(find_key(m, 9).unwrap(), "resource-scope.9")?;
    Ok(())
}

fn validate_capability_payload_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "capability-payload")?;
    ensure_keys_in_set(
        m,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16],
        &[1, 2, 3, 4, 6, 7, 8, 9, 10, 11, 12, 13, 14],
        "capability-payload",
    )?;
    if expect_uint(find_key(m, 1).unwrap(), "capability-payload.1")? != 1 {
        return Err(cddl_err("capability-payload.1 deve ser 1"));
    }
    for k in [2, 3, 4] {
        expect_bstr_len(find_key(m, k).unwrap(), 16, "capability-payload.id128")?;
    }
    if let Some(v) = find_key(m, 5) {
        expect_bstr_len(v, 16, "capability-payload.5")?;
    }
    for k in [6, 7, 8, 9, 10, 11] {
        let _ = expect_uint(find_key(m, k).unwrap(), "capability-payload.uint")?;
    }
    expect_bstr_len(find_key(m, 12).unwrap(), 32, "capability-payload.12")?;
    match find_key(m, 13).unwrap() {
        AosCborValue::Array(scopes) if !scopes.is_empty() => {
            for s in scopes {
                validate_resource_scope_value(s)?;
            }
        }
        _ => {
            return Err(cddl_err(
                "capability-payload.13: esperado [+ resource-scope]",
            ))
        }
    }
    expect_bool(find_key(m, 14).unwrap(), "capability-payload.14")?;
    if let Some(v) = find_key(m, 15) {
        expect_bstr_len(v, 32, "capability-payload.15")?;
    }
    if let Some(v) = find_key(m, 16) {
        expect_bstr_range(v, 1, 128, "capability-payload.16")?;
    }
    Ok(())
}

fn validate_revocation_snapshot_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "revocation-snapshot")?;
    ensure_keys_in_set(
        m,
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        &[1, 2, 3, 4, 5, 6, 7, 8, 9, 10],
        "revocation-snapshot",
    )?;
    if expect_uint(find_key(m, 1).unwrap(), "revocation-snapshot.1")? != 1 {
        return Err(cddl_err("revocation-snapshot.1 deve ser 1"));
    }
    expect_bstr_len(find_key(m, 2).unwrap(), 16, "revocation-snapshot.2")?;
    expect_bstr_len(find_key(m, 3).unwrap(), 16, "revocation-snapshot.3")?;
    for k in [4, 5, 6, 7] {
        let _ = expect_uint(find_key(m, k).unwrap(), "revocation-snapshot.uint")?;
    }
    expect_bstr_len(find_key(m, 8).unwrap(), 32, "revocation-snapshot.8")?;
    match find_key(m, 9).unwrap() {
        AosCborValue::Array(entries) => {
            for e in entries {
                let em = expect_map(e, "revocation-entry")?;
                ensure_keys_in_set(em, &[1, 2, 3, 4], &[1, 2, 3], "revocation-entry")?;
                expect_bstr_len(find_key(em, 1).unwrap(), 16, "revocation-entry.1")?;
                let _ = expect_uint(find_key(em, 2).unwrap(), "revocation-entry.2")?;
                let _ = expect_uint(find_key(em, 3).unwrap(), "revocation-entry.3")?;
                if let Some(ev) = find_key(em, 4) {
                    expect_bstr_len(ev, 32, "revocation-entry.4")?;
                }
            }
        }
        _ => {
            return Err(cddl_err(
                "revocation-snapshot.9: esperado [* revocation-entry]",
            ))
        }
    }
    expect_bstr_len(find_key(m, 10).unwrap(), 32, "revocation-snapshot.10")?;
    Ok(())
}

fn validate_effect_record_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "effect-record")?;
    let allowed: Vec<i64> = (1..=28).collect();
    let required = [
        1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 17, 18, 22, 24, 25, 26, 28,
    ];
    ensure_keys_in_set(m, &allowed, &required, "effect-record")?;
    if expect_uint(find_key(m, 1).unwrap(), "effect-record.1")? != 1 {
        return Err(cddl_err("effect-record.1 deve ser 1"));
    }
    for k in [2, 3, 6, 7, 8, 9] {
        expect_bstr_len(find_key(m, k).unwrap(), 16, "effect-record.id128")?;
    }
    for k in [4, 18, 24] {
        let _ = expect_uint(find_key(m, k).unwrap(), "effect-record.uint")?;
    }
    for k in [5, 12, 13, 14, 28] {
        expect_bstr_len(find_key(m, k).unwrap(), 32, "effect-record.digest256")?;
    }
    for k in [10, 11, 15] {
        expect_tstr_range(find_key(m, k).unwrap(), 1, 128, "effect-record.tstr")?;
    }
    let state = expect_uint(find_key(m, 17).unwrap(), "effect-record.17")?;
    if state > 5 {
        return Err(cddl_err("effect-record.17 fora de 0..=5"));
    }
    validate_idempotency_scope_value(find_key(m, 22).unwrap())?;
    expect_bstr_range(find_key(m, 25).unwrap(), 1, 64, "effect-record.25")?;
    expect_bstr_len(find_key(m, 26).unwrap(), 64, "effect-record.26")?;
    if let Some(v) = find_key(m, 16) {
        expect_bstr_len(v, 16, "effect-record.16")?;
    }
    if let Some(v) = find_key(m, 19) {
        let _ = expect_uint(v, "effect-record.19")?;
    }
    if let Some(v) = find_key(m, 20) {
        expect_bstr_len(v, 32, "effect-record.20")?;
    }
    if let Some(v) = find_key(m, 21) {
        expect_bstr_len(v, 32, "effect-record.21")?;
    }
    if let Some(v) = find_key(m, 23) {
        expect_tstr_range(v, 1, 128, "effect-record.23")?;
    }
    if let Some(v) = find_key(m, 27) {
        expect_bstr_len(v, 16, "effect-record.27")?;
    }
    Ok(())
}

fn validate_effect_checkpoint_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "effect-checkpoint")?;
    let all: Vec<i64> = (1..=11).collect();
    ensure_keys_in_set(m, &all, &all, "effect-checkpoint")?;
    if expect_uint(find_key(m, 1).unwrap(), "effect-checkpoint.1")? != 1 {
        return Err(cddl_err("effect-checkpoint.1 deve ser 1"));
    }
    for k in [2, 3] {
        expect_bstr_len(find_key(m, k).unwrap(), 16, "effect-checkpoint.id128")?;
    }
    for k in [4, 5, 8, 9] {
        let _ = expect_uint(find_key(m, k).unwrap(), "effect-checkpoint.uint")?;
    }
    for k in [6, 7, 11] {
        expect_bstr_len(find_key(m, k).unwrap(), 32, "effect-checkpoint.digest256")?;
    }
    expect_bstr_range(find_key(m, 10).unwrap(), 1, 64, "effect-checkpoint.10")?;
    Ok(())
}

fn validate_external_status_query_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "external-status-query")?;
    let allowed: Vec<i64> = (1..=11).collect();
    let required: Vec<i64> = (1..=10).collect();
    ensure_keys_in_set(m, &allowed, &required, "external-status-query")?;
    if expect_uint(find_key(m, 1).unwrap(), "external-status-query.1")? != 1 {
        return Err(cddl_err("external-status-query.1 deve ser 1"));
    }
    for k in [2, 3, 4] {
        expect_bstr_len(find_key(m, k).unwrap(), 16, "external-status-query.id128")?;
    }
    validate_idempotency_scope_value(find_key(m, 5).unwrap())?;
    expect_tstr_range(find_key(m, 6).unwrap(), 1, 128, "external-status-query.6")?;
    for k in [7, 8, 9] {
        let _ = expect_uint(find_key(m, k).unwrap(), "external-status-query.uint")?;
    }
    expect_bstr_len(find_key(m, 10).unwrap(), 32, "external-status-query.10")?;
    if let Some(v) = find_key(m, 11) {
        expect_tstr_range(v, 1, 128, "external-status-query.11")?;
    }
    Ok(())
}

fn validate_external_status_response_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "external-status-response")?;
    let allowed: Vec<i64> = (1..=14).collect();
    let required = [1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 14];
    ensure_keys_in_set(m, &allowed, &required, "external-status-response")?;
    if expect_uint(find_key(m, 1).unwrap(), "external-status-response.1")? != 1 {
        return Err(cddl_err("external-status-response.1 deve ser 1"));
    }
    for k in [2, 3, 4, 5] {
        expect_bstr_len(
            find_key(m, k).unwrap(),
            16,
            "external-status-response.id128",
        )?;
    }
    let observed = expect_uint(find_key(m, 6).unwrap(), "external-status-response.6")?;
    if observed > 4 {
        return Err(cddl_err("external-status-response.6 fora de 0..=4"));
    }
    expect_bool(find_key(m, 7).unwrap(), "external-status-response.7")?;
    expect_bool(find_key(m, 8).unwrap(), "external-status-response.8")?;
    let _ = expect_uint(find_key(m, 9).unwrap(), "external-status-response.9")?;
    expect_tstr_range(
        find_key(m, 10).unwrap(),
        1,
        128,
        "external-status-response.10",
    )?;
    for k in [11, 12, 14] {
        expect_bstr_len(
            find_key(m, k).unwrap(),
            32,
            "external-status-response.digest256",
        )?;
    }
    if let Some(v) = find_key(m, 13) {
        expect_tstr_range(v, 1, 128, "external-status-response.13")?;
    }
    Ok(())
}

fn validate_fixture_envelope_value(val: &AosCborValue) -> Result<(), AosConformanceError> {
    let m = expect_map(val, "fixture-envelope")?;
    ensure_keys_in_set(
        m,
        &[1, 2, 3, 4, 5, 6],
        &[1, 2, 3, 4, 5, 6],
        "fixture-envelope",
    )?;
    for k in [1, 2, 3, 4] {
        expect_tstr_range(find_key(m, k).unwrap(), 1, 128, "fixture-envelope.tstr")?;
    }
    match find_key(m, 5).unwrap() {
        AosCborValue::Bytes(_) => {}
        _ => return Err(cddl_err("fixture-envelope.5: esperado bstr")),
    }
    expect_bstr_len(find_key(m, 6).unwrap(), 32, "fixture-envelope.6")?;
    Ok(())
}

/// Extrai regras CDDL (RFC 8610) após remoção de comentários `; ...`, retornando
/// mapa `nome_regra -> corpo_normalizado`.
fn parse_aos_cddl_rules(
    cddl: &str,
) -> Result<std::collections::BTreeMap<String, String>, AosConformanceError> {
    let mut cleaned_lines = Vec::new();
    for raw_line in cddl.lines() {
        let mut in_string = false;
        let mut escaped = false;
        let mut cut = raw_line.len();
        for (idx, ch) in raw_line.char_indices() {
            if in_string {
                if escaped {
                    escaped = false;
                } else if ch == '\\' {
                    escaped = true;
                } else if ch == '"' {
                    in_string = false;
                }
            } else if ch == '"' {
                in_string = true;
            } else if ch == ';' {
                cut = idx;
                break;
            }
        }
        let line = raw_line[..cut].trim();
        if !line.is_empty() {
            cleaned_lines.push(line);
        }
    }

    let mut rules = std::collections::BTreeMap::new();
    let mut current_name: Option<String> = None;
    let mut current_body = String::new();
    let mut brace_depth: i32 = 0;
    let mut bracket_depth: i32 = 0;

    let flush_rule = |rules: &mut std::collections::BTreeMap<String, String>,
                      name: &mut Option<String>,
                      body: &mut String|
     -> Result<(), AosConformanceError> {
        if let Some(rule_name) = name.take() {
            let trimmed = body.trim().to_string();
            if trimmed.is_empty() {
                return Err(AosConformanceError::CddlContractIncomplete {
                    detail: format!("regra CDDL '{rule_name}' com corpo vazio"),
                });
            }
            if rules.insert(rule_name.clone(), trimmed).is_some() {
                return Err(AosConformanceError::CddlContractIncomplete {
                    detail: format!("regra CDDL duplicada: '{rule_name}'"),
                });
            }
            body.clear();
        }
        Ok(())
    };

    for line in cleaned_lines {
        if brace_depth == 0 && bracket_depth == 0 {
            if let Some((lhs, rhs)) = line.split_once('=') {
                let lhs_trim = lhs.trim();
                let is_rule_ident = !lhs_trim.is_empty()
                    && lhs_trim
                        .bytes()
                        .all(|b| b.is_ascii_alphanumeric() || b == b'-' || b == b'_');
                if is_rule_ident && !rhs.starts_with('>') {
                    flush_rule(&mut rules, &mut current_name, &mut current_body)?;
                    current_name = Some(lhs_trim.to_string());
                    current_body.push_str(rhs.trim());
                    for ch in rhs.chars() {
                        match ch {
                            '{' => brace_depth += 1,
                            '}' => brace_depth -= 1,
                            '[' => bracket_depth += 1,
                            ']' => bracket_depth -= 1,
                            _ => {}
                        }
                    }
                    if brace_depth < 0 || bracket_depth < 0 {
                        return Err(AosConformanceError::CddlContractIncomplete {
                            detail: format!("delimitadores desbalanceados na regra '{lhs_trim}'"),
                        });
                    }
                    if brace_depth == 0 && bracket_depth == 0 {
                        flush_rule(&mut rules, &mut current_name, &mut current_body)?;
                    }
                    continue;
                }
            }
        }

        if current_name.is_none() {
            return Err(AosConformanceError::CddlContractIncomplete {
                detail: format!("declaração CDDL fora de regra: '{line}'"),
            });
        }
        current_body.push('\n');
        current_body.push_str(line);
        for ch in line.chars() {
            match ch {
                '{' => brace_depth += 1,
                '}' => brace_depth -= 1,
                '[' => bracket_depth += 1,
                ']' => bracket_depth -= 1,
                _ => {}
            }
        }
        if brace_depth < 0 || bracket_depth < 0 {
            return Err(AosConformanceError::CddlContractIncomplete {
                detail: format!(
                    "delimitadores desbalanceados na regra '{}'",
                    current_name.as_deref().unwrap_or("<unknown>")
                ),
            });
        }
        if brace_depth == 0 && bracket_depth == 0 {
            flush_rule(&mut rules, &mut current_name, &mut current_body)?;
        }
    }

    if brace_depth != 0 || bracket_depth != 0 || current_name.is_some() {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra CDDL não fechada ao final do arquivo".to_string(),
        });
    }
    Ok(rules)
}

/// Extrai as entradas de mapa (`chave_inteira -> (opcional, tipo)`) de uma regra CDDL `{ ... }`.
fn parse_cddl_int_map_entries(
    rule_name: &str,
    body: &str,
) -> Result<std::collections::BTreeMap<i64, (bool, String)>, AosConformanceError> {
    let inner = body
        .strip_prefix('{')
        .and_then(|s| s.strip_suffix('}'))
        .ok_or_else(|| AosConformanceError::CddlContractIncomplete {
            detail: format!("regra '{rule_name}' deve ser um mapa CDDL delimitado por '{{ ... }}'"),
        })?;
    let mut entries = std::collections::BTreeMap::new();
    for raw_item in inner.lines() {
        let item = raw_item.trim().trim_end_matches(',').trim();
        if item.is_empty() {
            continue;
        }
        let (optional, rest) = if let Some(stripped) = item.strip_prefix('?') {
            (true, stripped.trim())
        } else {
            (false, item)
        };
        let (key_str, ty_str) =
            rest.split_once("=>")
                .ok_or_else(|| AosConformanceError::CddlContractIncomplete {
                    detail: format!("entrada de mapa inválida em '{rule_name}': '{item}'"),
                })?;
        let key: i64 =
            key_str
                .trim()
                .parse()
                .map_err(|_| AosConformanceError::CddlContractIncomplete {
                    detail: format!(
                        "chave não inteira '{}' na regra CDDL '{rule_name}'",
                        key_str.trim()
                    ),
                })?;
        if entries
            .insert(key, (optional, ty_str.trim().to_string()))
            .is_some()
        {
            return Err(AosConformanceError::CddlContractIncomplete {
                detail: format!("chave inteira duplicada {key} na regra CDDL '{rule_name}'"),
            });
        }
    }
    Ok(entries)
}

/// Valida estruturalmente o esquema CDDL canônico `docs/contracts/aos-core-v0.1.cddl`
/// (parser RFC 8610 de regras, mapas de chaves inteiras e restrições normativas),
/// substituindo a checagem anterior baseada em substrings.
pub fn validate_aos_cddl_contract(cddl: &str) -> Result<(), AosConformanceError> {
    // 1. Metadados epistêmicos e escopo fora de seL4 no cabeçalho normativo.
    for header_marker in [
        AOS_CONFORMANCE_PACKAGE_VERSION,
        AOS_CDDL_REFERENCE_PATH,
        AOS_CBOR_PROFILE,
        "ARKHE-AOS-AUTH-001-v1",
        AOS_COSE_LEGACY_DRAFT_AAD,
        "ARKHE/AOS-EFFECT/RECORD/v1",
        AOS_EPISTEMIC_STATUS,
        AOS_EPISTEMIC_CDDL,
        AOS_EPISTEMIC_IMPLEMENTATION,
        AOS_EPISTEMIC_FREEZE,
        "AOS-MICROKERNEL",
        "seL4",
    ] {
        if !cddl.contains(header_marker) {
            return Err(AosConformanceError::CddlContractIncomplete {
                detail: format!("metadado normativo ausente no cabeçalho CDDL: '{header_marker}'"),
            });
        }
    }

    // 2. Parsing estrutural real das regras CDDL (comentários removidos, balanceamento verificado).
    let rules = parse_aos_cddl_rules(cddl)?;

    let require_rule = |name: &str| -> Result<&String, AosConformanceError> {
        rules
            .get(name)
            .ok_or_else(|| AosConformanceError::CddlContractIncomplete {
                detail: format!("regra CDDL obrigatória ausente: '{name}'"),
            })
    };

    // Primitivos canônicos obrigatórios
    if require_rule("id128")? != "bstr .size 16" {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'id128' deve ser 'bstr .size 16'".to_string(),
        });
    }
    if require_rule("digest256")? != "bstr .size 32" {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'digest256' deve ser 'bstr .size 32'".to_string(),
        });
    }
    if require_rule("ed25519-sig")? != "bstr .size 64" {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'ed25519-sig' deve ser 'bstr .size 64'".to_string(),
        });
    }
    let _ = require_rule("kid-bytes")?;

    // Envelope COSE_Sign1 e Sig_structure
    let protected_map = parse_cddl_int_map_entries(
        "aos-cose-protected-map",
        require_rule("aos-cose-protected-map")?,
    )?;
    if protected_map.get(&1) != Some(&(false, "-8".to_string()))
        || protected_map.get(&3) != Some(&(false, format!("\"{AOS_COSE_CONTENT_TYPE}\"")))
        || protected_map.get(&4) != Some(&(false, "kid-bytes".to_string()))
        || protected_map.len() != 3
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'aos-cose-protected-map' diverge das chaves {1: -8, 3: content_type, 4: kid-bytes}"
                .to_string(),
        });
    }
    if require_rule("aos-cose-unprotected-map")?.replace(' ', "") != "{}" {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'aos-cose-unprotected-map' deve ser '{}'".to_string(),
        });
    }
    let cose_sign1_body = require_rule("aos-cose-sign1")?;
    if !cose_sign1_body.starts_with('[')
        || !cose_sign1_body.ends_with(']')
        || !cose_sign1_body.contains("bstr .cbor aos-cose-protected-map")
        || !cose_sign1_body.contains("aos-cose-unprotected-map")
        || !cose_sign1_body.contains("bstr .cbor capability-payload")
        || !cose_sign1_body.contains("ed25519-sig")
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'aos-cose-sign1' incompleta".to_string(),
        });
    }
    let sig_struct_body = require_rule("aos-cose-sig-structure")?;
    if !sig_struct_body.contains("\"Signature1\"")
        || !sig_struct_body.contains(&format!("h'{AOS_COSE_EXTERNAL_AAD_HEX}'"))
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'aos-cose-sig-structure' não fixa Signature1 e external_aad canônico"
                .to_string(),
        });
    }

    // resource-scope: 8 => id128 e 9 => uint obrigatórios
    let resource_scope =
        parse_cddl_int_map_entries("resource-scope", require_rule("resource-scope")?)?;
    if resource_scope.get(&8) != Some(&(false, "id128".to_string()))
        || resource_scope.get(&9) != Some(&(false, "uint".to_string()))
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'resource-scope' exige 8 => id128 e 9 => uint obrigatórios".to_string(),
        });
    }

    // capability-payload e revocation-snapshot
    let cap_payload =
        parse_cddl_int_map_entries("capability-payload", require_rule("capability-payload")?)?;
    if cap_payload.len() != 16
        || cap_payload.get(&13) != Some(&(false, "[+ resource-scope]".to_string()))
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail:
                "regra 'capability-payload' deve declarar 16 campos com 13 => [+ resource-scope]"
                    .to_string(),
        });
    }
    let rev_snapshot =
        parse_cddl_int_map_entries("revocation-snapshot", require_rule("revocation-snapshot")?)?;
    if rev_snapshot.len() != 10 {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'revocation-snapshot' deve declarar 10 campos".to_string(),
        });
    }

    // idempotency-scope (5 campos) e effect-record (28 campos, 22 => idempotency-scope, 28 => digest256)
    let idemp_scope =
        parse_cddl_int_map_entries("idempotency-scope", require_rule("idempotency-scope")?)?;
    if idemp_scope.len() != 5 {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'idempotency-scope' deve declarar 5 campos obrigatórios".to_string(),
        });
    }
    let effect_record =
        parse_cddl_int_map_entries("effect-record", require_rule("effect-record")?)?;
    if effect_record.len() != 28
        || effect_record.get(&22) != Some(&(false, "idempotency-scope".to_string()))
        || effect_record.get(&28) != Some(&(false, "digest256".to_string()))
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'effect-record' deve declarar 28 campos com 22 => idempotency-scope e 28 => digest256"
                .to_string(),
        });
    }
    let _ = parse_cddl_int_map_entries("effect-checkpoint", require_rule("effect-checkpoint")?)?;

    // external-status-query (10 => digest256) e external-status-response (14 => digest256)
    let ext_query = parse_cddl_int_map_entries(
        "external-status-query",
        require_rule("external-status-query")?,
    )?;
    if ext_query.get(&10) != Some(&(false, "digest256".to_string())) {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'external-status-query' exige 10 => digest256 obrigatório".to_string(),
        });
    }
    let ext_resp = parse_cddl_int_map_entries(
        "external-status-response",
        require_rule("external-status-response")?,
    )?;
    if ext_resp.get(&14) != Some(&(false, "digest256".to_string())) {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail: "regra 'external-status-response' exige 14 => digest256 obrigatório"
                .to_string(),
        });
    }

    // fixture-envelope (chaves 1..=6)
    let fx_env = parse_cddl_int_map_entries("fixture-envelope", require_rule("fixture-envelope")?)?;
    let fx_keys: Vec<i64> = fx_env.keys().copied().collect();
    if fx_keys != [1, 2, 3, 4, 5, 6]
        || fx_env.get(&5) != Some(&(false, "bstr".to_string()))
        || fx_env.get(&6) != Some(&(false, "digest256".to_string()))
    {
        return Err(AosConformanceError::CddlContractIncomplete {
            detail:
                "regra 'fixture-envelope' deve declarar chaves 1..=6 com 5 => bstr e 6 => digest256"
                    .to_string(),
        });
    }

    Ok(())
}

/// Valida estritamente o bloco `reference_digests` (`auth-vector-manifest` e
/// `effect-hash-chain-manifest`) e os estados epistêmicos canônicos no manifesto
/// JSON de vetores de conformidade.
pub fn validate_aos_reference_digests_manifest(
    manifest: &serde_json::Value,
) -> Result<(), AosConformanceError> {
    let check_str = |ptr: &str, expected: &str| -> Result<(), AosConformanceError> {
        let actual = manifest.pointer(ptr).and_then(serde_json::Value::as_str);
        if actual != Some(expected) {
            return Err(AosConformanceError::ReferenceManifestMismatch {
                detail: format!(
                    "campo '{ptr}' divergente: esperado '{expected}', recebido {actual:?}"
                ),
            });
        }
        Ok(())
    };
    let check_u64 = |ptr: &str, expected: u64| -> Result<(), AosConformanceError> {
        let actual = manifest.pointer(ptr).and_then(serde_json::Value::as_u64);
        if actual != Some(expected) {
            return Err(AosConformanceError::ReferenceManifestMismatch {
                detail: format!(
                    "campo '{ptr}' divergente: esperado {expected}, recebido {actual:?}"
                ),
            });
        }
        Ok(())
    };

    check_str("/package_id", AOS_CONFORMANCE_PACKAGE_VERSION)?;
    check_str("/cddl_reference/path", AOS_CDDL_REFERENCE_PATH)?;
    check_str("/cddl_reference/cddl_sha256", AOS_CDDL_REFERENCE_SHA256)?;
    check_str("/cddl_reference/reference_status", AOS_EPISTEMIC_STATUS)?;

    check_str("/epistemic_state/status", AOS_EPISTEMIC_STATUS)?;
    check_str("/epistemic_state/cddl", AOS_EPISTEMIC_CDDL)?;
    check_str(
        "/epistemic_state/implementation",
        AOS_EPISTEMIC_IMPLEMENTATION,
    )?;
    check_str("/epistemic_state/freeze", AOS_EPISTEMIC_FREEZE)?;

    check_str(
        "/reference_digests/auth-vector-manifest/reference_status",
        AOS_EPISTEMIC_STATUS,
    )?;
    check_u64(
        "/reference_digests/auth-vector-manifest/auth-capability-payload.cbor/byte_length",
        AOS_REF_AUTH_CAPABILITY_PAYLOAD_BYTES,
    )?;
    check_str(
        "/reference_digests/auth-vector-manifest/auth-capability-payload.cbor/sha256",
        AOS_REF_AUTH_CAPABILITY_PAYLOAD_SHA256,
    )?;
    check_u64(
        "/reference_digests/auth-vector-manifest/auth-protected-header.cbor/byte_length",
        AOS_REF_AUTH_PROTECTED_HEADER_BYTES,
    )?;
    check_str(
        "/reference_digests/auth-vector-manifest/auth-protected-header.cbor/sha256",
        AOS_REF_AUTH_PROTECTED_HEADER_SHA256,
    )?;
    check_u64(
        "/reference_digests/auth-vector-manifest/auth-sig-structure.cbor/byte_length",
        AOS_REF_AUTH_SIG_STRUCTURE_BYTES,
    )?;
    check_str(
        "/reference_digests/auth-vector-manifest/auth-sig-structure.cbor/sha256",
        AOS_REF_AUTH_SIG_STRUCTURE_SHA256,
    )?;
    check_u64(
        "/reference_digests/auth-vector-manifest/auth-cose-sign1.cbor/byte_length",
        AOS_REF_AUTH_COSE_SIGN1_BYTES,
    )?;
    check_str(
        "/reference_digests/auth-vector-manifest/auth-cose-sign1.cbor/sha256",
        AOS_REF_AUTH_COSE_SIGN1_SHA256,
    )?;
    check_str(
        "/reference_digests/auth-vector-manifest/signature_hex",
        AOS_REF_AUTH_SIGNATURE_HEX,
    )?;

    check_str(
        "/reference_digests/effect-hash-chain-manifest/reference_status",
        AOS_EPISTEMIC_STATUS,
    )?;
    check_str(
        "/reference_digests/effect-hash-chain-manifest/effect-record-001/sha256",
        AOS_REF_EFFECT_RECORD_001_SHA256,
    )?;
    check_str(
        "/reference_digests/effect-hash-chain-manifest/effect-record-002/sha256",
        AOS_REF_EFFECT_RECORD_002_SHA256,
    )?;

    Ok(())
}

fn parse_aos_cose_protected_header(
    protected_raw: &[u8],
    max_bytes: usize,
) -> Result<AosCoseProtectedHeader, AosConformanceError> {
    let decoded = AosCborValue::decode_det_cbor(protected_raw, max_bytes)?;
    let AosCborValue::Map(entries) = decoded else {
        return Err(AosConformanceError::InvalidProtectedHeader {
            detail: "protected header deve ser um mapa CBOR de chaves inteiras".to_string(),
        });
    };

    let mut alg: Option<i64> = None;
    let mut content_type: Option<String> = None;
    let mut kid: Option<Vec<u8>> = None;

    for (key, value) in entries {
        match key {
            1 => match value {
                AosCborValue::Int(v) if v == i128::from(AOS_COSE_ALG_EDDSA) => {
                    alg = Some(AOS_COSE_ALG_EDDSA);
                }
                other => {
                    return Err(AosConformanceError::InvalidProtectedHeader {
                        detail: format!("alg (chave 1) deve ser -8 (EdDSA), recebido {other:?}"),
                    });
                }
            },
            3 => match value {
                AosCborValue::Text(s) if s == AOS_COSE_CONTENT_TYPE => {
                    content_type = Some(s);
                }
                other => {
                    return Err(AosConformanceError::InvalidProtectedHeader {
                        detail: format!(
                            "content_type (chave 3) deve ser '{AOS_COSE_CONTENT_TYPE}', recebido {other:?}"
                        ),
                    });
                }
            },
            4 => match value {
                AosCborValue::Bytes(b) if !b.is_empty() && b.len() <= 64 => {
                    kid = Some(b);
                }
                other => {
                    return Err(AosConformanceError::InvalidProtectedHeader {
                        detail: format!(
                            "kid (chave 4) deve ser bstr de 1..=64 bytes, recebido {other:?}"
                        ),
                    });
                }
            },
            unknown => {
                return Err(AosConformanceError::UnknownField {
                    context: "aos-cose-protected-map".to_string(),
                    key: unknown,
                });
            }
        }
    }

    Ok(AosCoseProtectedHeader {
        alg: alg.ok_or_else(|| AosConformanceError::InvalidProtectedHeader {
            detail: "chave obrigatória 1 (alg) ausente".to_string(),
        })?,
        content_type: content_type.ok_or_else(|| AosConformanceError::InvalidProtectedHeader {
            detail: "chave obrigatória 3 (content_type) ausente".to_string(),
        })?,
        kid: kid.ok_or_else(|| AosConformanceError::InvalidProtectedHeader {
            detail: "chave obrigatória 4 (kid) ausente".to_string(),
        })?,
    })
}

fn encode_cbor_uint(major: u8, val: u64, out: &mut Vec<u8>) {
    let prefix = major << 5;
    if val <= 23 {
        out.push(prefix | (val as u8));
    } else if val <= u64::from(u8::MAX) {
        out.push(prefix | 24);
        out.push(val as u8);
    } else if val <= u64::from(u16::MAX) {
        out.push(prefix | 25);
        out.extend_from_slice(&(val as u16).to_be_bytes());
    } else if val <= u64::from(u32::MAX) {
        out.push(prefix | 26);
        out.extend_from_slice(&(val as u32).to_be_bytes());
    } else {
        out.push(prefix | 27);
        out.extend_from_slice(&val.to_be_bytes());
    }
}

fn encode_cbor_int_key(key: i64) -> Vec<u8> {
    let mut buf = Vec::with_capacity(9);
    if key >= 0 {
        encode_cbor_uint(0, key as u64, &mut buf);
    } else {
        let neg = (-1i128 - i128::from(key)) as u64;
        encode_cbor_uint(1, neg, &mut buf);
    }
    buf
}

fn encode_cbor_value(
    value: &AosCborValue,
    out: &mut Vec<u8>,
    depth: usize,
) -> Result<(), AosConformanceError> {
    if depth > AOS_MAX_CBOR_DEPTH {
        return Err(AosConformanceError::MaxDepthExceeded {
            max: AOS_MAX_CBOR_DEPTH,
        });
    }
    match value {
        AosCborValue::Int(n) => {
            if *n >= 0 {
                let u = u64::try_from(*n)
                    .map_err(|_| AosConformanceError::NonCanonicalInteger { offset: out.len() })?;
                encode_cbor_uint(0, u, out);
            } else {
                let neg = u64::try_from(-1i128 - *n)
                    .map_err(|_| AosConformanceError::NonCanonicalInteger { offset: out.len() })?;
                encode_cbor_uint(1, neg, out);
            }
        }
        AosCborValue::Bytes(bytes) => {
            encode_cbor_uint(2, bytes.len() as u64, out);
            out.extend_from_slice(bytes);
        }
        AosCborValue::Text(text) => {
            encode_cbor_uint(3, text.len() as u64, out);
            out.extend_from_slice(text.as_bytes());
        }
        AosCborValue::Array(items) => {
            encode_cbor_uint(4, items.len() as u64, out);
            for item in items {
                encode_cbor_value(item, out, depth + 1)?;
            }
        }
        AosCborValue::Map(entries) => {
            let mut keyed: Vec<(Vec<u8>, i64, &AosCborValue)> = entries
                .iter()
                .map(|(k, v)| (encode_cbor_int_key(*k), *k, v))
                .collect();
            keyed.sort_by(|a, b| a.0.cmp(&b.0));
            for window in keyed.windows(2) {
                if window[0].0 == window[1].0 {
                    return Err(AosConformanceError::DuplicateMapKey { key: window[1].1 });
                }
            }
            encode_cbor_uint(5, keyed.len() as u64, out);
            for (key_bytes, _, val) in keyed {
                out.extend_from_slice(&key_bytes);
                encode_cbor_value(val, out, depth + 1)?;
            }
        }
        AosCborValue::Bool(false) => out.push(0xf4),
        AosCborValue::Bool(true) => out.push(0xf5),
        AosCborValue::Null => out.push(0xf6),
    }
    Ok(())
}

fn read_cbor_arg(
    bytes: &[u8],
    cursor: &mut usize,
) -> Result<(u8, u64, usize), AosConformanceError> {
    let start = *cursor;
    let initial = *bytes
        .get(start)
        .ok_or(AosConformanceError::TruncatedInput { offset: start })?;
    *cursor += 1;
    let major = initial >> 5;
    let ai = initial & 0x1f;

    if ai == 31 {
        return Err(AosConformanceError::IndefiniteLengthForbidden { offset: start });
    }
    if major == 7 {
        return Ok((major, u64::from(ai), start));
    }

    let val = match ai {
        0..=23 => u64::from(ai),
        24 => {
            let b = *bytes
                .get(*cursor)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += 1;
            if b < 24 {
                return Err(AosConformanceError::NonCanonicalInteger { offset: start });
            }
            u64::from(b)
        }
        25 => {
            let slice = bytes
                .get(*cursor..*cursor + 2)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += 2;
            let v = u16::from_be_bytes([slice[0], slice[1]]);
            if v <= u16::from(u8::MAX) {
                return Err(AosConformanceError::NonCanonicalInteger { offset: start });
            }
            u64::from(v)
        }
        26 => {
            let slice = bytes
                .get(*cursor..*cursor + 4)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += 4;
            let v = u32::from_be_bytes([slice[0], slice[1], slice[2], slice[3]]);
            if v <= u32::from(u16::MAX) {
                return Err(AosConformanceError::NonCanonicalInteger { offset: start });
            }
            u64::from(v)
        }
        27 => {
            let slice = bytes
                .get(*cursor..*cursor + 8)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += 8;
            let v = u64::from_be_bytes([
                slice[0], slice[1], slice[2], slice[3], slice[4], slice[5], slice[6], slice[7],
            ]);
            if v <= u64::from(u32::MAX) {
                return Err(AosConformanceError::NonCanonicalInteger { offset: start });
            }
            v
        }
        _ => {
            return Err(AosConformanceError::NonCanonicalInteger { offset: start });
        }
    };
    Ok((major, val, start))
}

fn decode_cbor_value(
    bytes: &[u8],
    cursor: &mut usize,
    depth: usize,
) -> Result<AosCborValue, AosConformanceError> {
    if depth > AOS_MAX_CBOR_DEPTH {
        return Err(AosConformanceError::MaxDepthExceeded {
            max: AOS_MAX_CBOR_DEPTH,
        });
    }
    let (major, val, start) = read_cbor_arg(bytes, cursor)?;
    match major {
        0 => Ok(AosCborValue::Int(i128::from(val))),
        1 => Ok(AosCborValue::Int(-1i128 - i128::from(val))),
        2 => {
            let len = usize::try_from(val)
                .map_err(|_| AosConformanceError::TruncatedInput { offset: *cursor })?;
            let slice = bytes
                .get(*cursor..*cursor + len)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += len;
            Ok(AosCborValue::Bytes(slice.to_vec()))
        }
        3 => {
            let len = usize::try_from(val)
                .map_err(|_| AosConformanceError::TruncatedInput { offset: *cursor })?;
            let slice = bytes
                .get(*cursor..*cursor + len)
                .ok_or(AosConformanceError::TruncatedInput { offset: *cursor })?;
            *cursor += len;
            let text = std::str::from_utf8(slice)
                .map_err(|err| AosConformanceError::InvalidUtf8 {
                    detail: err.to_string(),
                })?
                .to_string();
            Ok(AosCborValue::Text(text))
        }
        4 => {
            let len = usize::try_from(val)
                .map_err(|_| AosConformanceError::TruncatedInput { offset: *cursor })?;
            if len > bytes.len().saturating_sub(*cursor) {
                return Err(AosConformanceError::TruncatedInput { offset: *cursor });
            }
            let mut items = Vec::with_capacity(len);
            for _ in 0..len {
                items.push(decode_cbor_value(bytes, cursor, depth + 1)?);
            }
            Ok(AosCborValue::Array(items))
        }
        5 => {
            let len = usize::try_from(val)
                .map_err(|_| AosConformanceError::TruncatedInput { offset: *cursor })?;
            if len.saturating_mul(2) > bytes.len().saturating_sub(*cursor) {
                return Err(AosConformanceError::TruncatedInput { offset: *cursor });
            }
            let mut entries = Vec::with_capacity(len);
            let mut prev_key_bytes: Option<&[u8]> = None;
            for _ in 0..len {
                let key_start = *cursor;
                let key_val = decode_cbor_value(bytes, cursor, depth + 1)?;
                let key_end = *cursor;
                let key_slice = &bytes[key_start..key_end];
                let AosCborValue::Int(key_i128) = key_val else {
                    return Err(AosConformanceError::NonIntegerMapKey);
                };
                let key_i64 =
                    i64::try_from(key_i128).map_err(|_| AosConformanceError::NonIntegerMapKey)?;
                if let Some(prev) = prev_key_bytes {
                    match prev.cmp(key_slice) {
                        std::cmp::Ordering::Less => {}
                        std::cmp::Ordering::Equal => {
                            return Err(AosConformanceError::DuplicateMapKey { key: key_i64 });
                        }
                        std::cmp::Ordering::Greater => {
                            return Err(AosConformanceError::UnsortedMapKeys { key: key_i64 });
                        }
                    }
                }
                prev_key_bytes = Some(key_slice);
                let val_item = decode_cbor_value(bytes, cursor, depth + 1)?;
                entries.push((key_i64, val_item));
            }
            Ok(AosCborValue::Map(entries))
        }
        6 => Err(AosConformanceError::TagForbidden { tag: val }),
        7 => match val as u8 {
            20 => Ok(AosCborValue::Bool(false)),
            21 => Ok(AosCborValue::Bool(true)),
            22 => Ok(AosCborValue::Null),
            25..=27 => Err(AosConformanceError::FloatForbidden { offset: start }),
            other => Err(AosConformanceError::UnsupportedSimpleValue {
                simple: other,
                offset: start,
            }),
        },
        _ => Err(AosConformanceError::UnsupportedSimpleValue {
            simple: major,
            offset: start,
        }),
    }
}

// =============================================================================
// AOS-JSON-C14N-1 — Perfil Canônico JSON Estrito, Unicode 18.0.0 Pinado e Preimage
// (`AOS-UCF-ADAPTER-MANIFEST-CANONICALIZATION-SPEC-v0.1`)
// =============================================================================

/// Identificador normativo do perfil JSON canônico (`AOS-JSON-C14N-1`).
pub const AOS_JSON_C14N_1_PROFILE_ID: &str = "AOS-JSON-C14N-1";
/// Versão Unicode embutida e pinada no crate Rust `unicode-normalization = "=0.1.26"`.
pub const AOS_JSON_C14N_1_RUST_UNICODE_VERSION: (u8, u8, u8) = (18, 0, 0);
/// Versão Unicode comum pinada para paridade estrita Rust + Python (tabela UCD 18.0.0).
pub const AOS_JSON_C14N_1_COMMON_UNICODE_VERSION: &str = "18.0.0";
/// Versão normativa da especificação `C14N-B01`.
pub const AOS_JSON_C14N_1_SPEC_UNICODE_VERSION: &str = "18.0.0";
/// Domínio criptográfico do digest determinístico da tabela Unicode NFC.
pub const AOS_JSON_C14N_1_NFC_TABLE_DOMAIN: &[u8] = b"ARKHE/AOS-JSON-C14N-1/NFC-TABLE/v1";
/// Contagem esperada de escalares Unicode cujo mapeamento NFC difere do próprio code point.
pub const AOS_JSON_C14N_1_NFC_TABLE_SCALAR_COUNT: usize = 1120;
/// Digest SHA-256 esperado da tabela NFC pinada (verificado em Rust e Python).
pub const AOS_JSON_C14N_1_NFC_TABLE_SHA256: &str =
    "5760e05e245a7f8e776477895af94f3db2c668f1c74f2ddae9b070158debf558";
/// Maior inteiro não negativo interoperável em `AOS-JSON-C14N-1` (`2^53 - 1`).
pub const AOS_JSON_C14N_1_SAFE_UINT_MAX: u64 = 9_007_199_254_740_991;
/// Profundidade máxima de aninhamento JSON em `AOS-JSON-C14N-1`.
pub const AOS_JSON_C14N_1_MAX_DEPTH: usize = 64;
/// Prefixo mágico binário do preimage de assinatura (`ASCII("AOS-SIG-PREIMAGE-V1") || 0x00`).
pub const AOS_JSON_C14N_1_SIG_PREIMAGE_MAGIC: &[u8] = b"AOS-SIG-PREIMAGE-V1\0";
/// Domínio ASCII canônico do preimage de assinatura de `AdapterManifest`.
pub const AOS_JSON_C14N_1_SIG_DOMAIN: &[u8] = b"ARKHE-OS:AOS-UCF-ADAPTER-MANIFEST";
/// Versão contratual ASCII canônica do preimage de assinatura.
pub const AOS_JSON_C14N_1_CONTRACT_VERSION: &[u8] = b"0.1.0";

/// Erros *fail-closed* do perfil `AOS-JSON-C14N-1`.
#[derive(Debug, thiserror::Error, Clone, PartialEq, Eq)]
pub enum AosJsonC14nError {
    #[error("ERR_C14N_INVALID_UTF8: entrada não é UTF-8 válido: {detail}")]
    InvalidUtf8 { detail: String },

    #[error("ERR_C14N_UTF8_BOM_FORBIDDEN: BOM UTF-8 (0xEF 0xBB 0xBF) é proibido")]
    Utf8BomForbidden,

    #[error("ERR_C14N_MAX_DEPTH_EXCEEDED: profundidade JSON excede o limite de {max}")]
    MaxDepthExceeded { max: usize },

    #[error("ERR_C14N_MALFORMED_JSON: JSON malformado na posição {offset}: {detail}")]
    MalformedJson { offset: usize, detail: String },

    #[error(
        "ERR_C14N_TRAILING_BYTES: bytes excedentes após o valor JSON raiz na posição {offset}"
    )]
    TrailingBytes { offset: usize },

    #[error("ERR_C14N_INVALID_UNICODE: escape ou code point Unicode inválido na posição {offset}: {detail}")]
    InvalidUnicode { offset: usize, detail: String },

    #[error("REJECTED_NON_NFC_STRING: string fora da forma normal Unicode NFC em '{path}'")]
    RejectedNonNfcString { path: String },

    #[error(
        "ERR_C14N_DUPLICATE_KEY: chave de objeto duplicada após decodificação em '{path}': '{key}'"
    )]
    DuplicateKey { path: String, key: String },

    #[error("ERR_C14N_INVALID_NUMBER: token numérico inválido em '{path}' ('{token}'): {detail}")]
    InvalidNumericToken {
        path: String,
        token: String,
        detail: String,
    },

    #[error(
        "REJECTED_DUPLICATE_SET_MEMBER: elemento duplicado em array conjunto '{path}': '{member}'"
    )]
    RejectedDuplicateSetMember { path: String, member: String },

    #[error("ERR_C14N_INVALID_SET_ELEMENT: elemento incompatível com política de array conjunto em '{path}': {detail}")]
    InvalidSetElement { path: String, detail: String },

    #[error("ERR_C14N_UNICODE_VERSION_MISMATCH: versão Unicode divergente: esperado '{expected}', obtido '{actual}'")]
    UnicodeVersionMismatch { expected: String, actual: String },

    #[error("ERR_C14N_NFC_TABLE_DIGEST_MISMATCH: digest da tabela NFC divergente: esperado '{expected}', obtido '{actual}'")]
    NfcTableDigestMismatch { expected: String, actual: String },

    #[error("ERR_C14N_PROFILE_CONTRACT_MISMATCH: contrato AOS-JSON-C14N-1-PROFILE.json inválido: {detail}")]
    ProfileContractMismatch { detail: String },

    #[error("ERR_C14N_INVALID_PREIMAGE_FIELD: campo inválido no preimage de assinatura: {detail}")]
    InvalidPreimageField { detail: String },
}

/// Política semântica de ordenação para arrays em `AOS-JSON-C14N-1` (§6).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum AosJsonArrayPolicy {
    /// Preserva integralmente a ordem original dos elementos (padrão para sequências e extensões).
    Preserve,
    /// Array conjunto de strings: rejeita duplicatas e ordena por unidades UTF-16 unsigned.
    SetOfStrings,
    /// Array conjunto de objetos catalogados: rejeita IDs duplicados e ordena pela chave string informada.
    SetOfObjectsByKey(String),
}

/// Retorna a versão Unicode `(major, minor, patch)` embutida no crate pinado `unicode-normalization`.
pub fn aos_json_c14n_1_runtime_unicode_version() -> (u8, u8, u8) {
    unicode_normalization::UNICODE_VERSION
}

/// Formata uma tupla `(major, minor, patch)` no formato semântico `"X.Y.Z"`.
pub fn format_unicode_version(version: (u8, u8, u8)) -> String {
    format!("{}.{}.{}", version.0, version.1, version.2)
}

/// Computa o digest SHA-256 determinístico da tabela Unicode NFC ativa no runtime,
/// varrendo todos os escalares Unicode (`U+0000..=U+10FFFF`, excluindo surrogates).
///
/// Retorna `(contagem_nao_nfc, sha256_hex_lowercase)`.
pub fn compute_aos_json_c14n_1_nfc_table_digest() -> (usize, String) {
    use sha2::{Digest, Sha256};

    let mut hasher = Sha256::new();
    hasher.update(AOS_JSON_C14N_1_NFC_TABLE_DOMAIN);
    hasher.update([0x00u8]);

    let mut count = 0usize;
    let mut single_buf = [0u8; 4];
    for cp in 0u32..=0x10_FFFF {
        let Some(ch) = char::from_u32(cp) else {
            continue;
        };
        let original: &str = ch.encode_utf8(&mut single_buf);
        let nfc: String = original.nfc().collect();
        if nfc != original {
            count += 1;
            let entry = format!("{cp:06X}:{}\n", hex::encode(nfc.as_bytes()));
            hasher.update(entry.as_bytes());
        }
    }

    (count, hex::encode(hasher.finalize()))
}

/// Valida o artefato contratual `docs/contracts/AOS-JSON-C14N-1-PROFILE.json` contra
/// a versão Unicode pinada e o digest da tabela NFC computado em tempo de execução.
pub fn validate_aos_json_c14n_1_profile(
    profile: &serde_json::Value,
) -> Result<(), AosJsonC14nError> {
    let check_str = |ptr: &str, expected: &str| -> Result<(), AosJsonC14nError> {
        let actual = profile.pointer(ptr).and_then(serde_json::Value::as_str);
        if actual != Some(expected) {
            return Err(AosJsonC14nError::ProfileContractMismatch {
                detail: format!(
                    "campo '{ptr}' divergente: esperado '{expected}', obtido {actual:?}"
                ),
            });
        }
        Ok(())
    };

    check_str("/profile_id", AOS_JSON_C14N_1_PROFILE_ID)?;
    if profile.pointer("/adr").is_some() {
        return Err(AosJsonC14nError::ProfileContractMismatch {
            detail: "bloco legado '/adr' (emenda Unicode 15.0.0) não é permitido sob paridade estrita Unicode 18.0.0"
                .to_string(),
        });
    }
    check_str(
        "/unicode_policy/pinned_version",
        AOS_JSON_C14N_1_SPEC_UNICODE_VERSION,
    )?;
    check_str("/unicode_policy/normalization_form", "NFC")?;
    check_str(
        "/unicode_policy/mutation_policy",
        "REJECT_NON_NFC_DO_NOT_AUTO_NORMALIZE",
    )?;
    check_str(
        "/unicode_policy/rust_library/crate",
        "unicode-normalization",
    )?;
    check_str("/unicode_policy/rust_library/pinned_version", "=0.1.26")?;
    check_str(
        "/unicode_policy/python_library/embedded_unicode_version",
        AOS_JSON_C14N_1_COMMON_UNICODE_VERSION,
    )?;
    let python_table_sha256 = profile
        .pointer("/unicode_policy/python_library/ucd_nfc_table_sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail:
                "campo obrigatório '/unicode_policy/python_library/ucd_nfc_table_sha256' ausente"
                    .to_string(),
        })?;
    if python_table_sha256.len() != 64
        || !python_table_sha256
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(AosJsonC14nError::ProfileContractMismatch {
            detail: format!(
                "campo '/unicode_policy/python_library/ucd_nfc_table_sha256' inválido: '{python_table_sha256}'"
            ),
        });
    }

    let declared_common = profile
        .pointer("/unicode_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo obrigatório '/unicode_version' ausente".to_string(),
        })?;
    if declared_common != AOS_JSON_C14N_1_COMMON_UNICODE_VERSION {
        return Err(AosJsonC14nError::UnicodeVersionMismatch {
            expected: AOS_JSON_C14N_1_COMMON_UNICODE_VERSION.to_string(),
            actual: declared_common.to_string(),
        });
    }

    let runtime_ver = format_unicode_version(aos_json_c14n_1_runtime_unicode_version());
    let declared_rust_ver = profile
        .pointer("/unicode_policy/rust_library/embedded_unicode_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/unicode_policy/rust_library/embedded_unicode_version' ausente"
                .to_string(),
        })?;
    let expected_rust_ver = format_unicode_version(AOS_JSON_C14N_1_RUST_UNICODE_VERSION);
    if runtime_ver != expected_rust_ver || declared_rust_ver != runtime_ver {
        return Err(AosJsonC14nError::UnicodeVersionMismatch {
            expected: format!("{expected_rust_ver} (runtime={runtime_ver})"),
            actual: declared_rust_ver.to_string(),
        });
    }

    let declared_digest = profile
        .pointer("/unicode_policy/nfc_tables_digest/sha256")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/unicode_policy/nfc_tables_digest/sha256' ausente".to_string(),
        })?;
    let (computed_count, computed_digest) = compute_aos_json_c14n_1_nfc_table_digest();
    if declared_digest != computed_digest || computed_digest != AOS_JSON_C14N_1_NFC_TABLE_SHA256 {
        return Err(AosJsonC14nError::NfcTableDigestMismatch {
            expected: computed_digest,
            actual: declared_digest.to_string(),
        });
    }

    let declared_count = profile
        .pointer("/unicode_policy/nfc_tables_digest/non_nfc_scalar_count")
        .and_then(serde_json::Value::as_u64)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/unicode_policy/nfc_tables_digest/non_nfc_scalar_count' ausente"
                .to_string(),
        })?;
    if declared_count != computed_count as u64 {
        return Err(AosJsonC14nError::ProfileContractMismatch {
            detail: format!(
                "non_nfc_scalar_count divergente: esperado {computed_count}, obtido {declared_count}"
            ),
        });
    }

    let b12_status = profile
        .pointer("/blockers_status/C14N-B12/status")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/blockers_status/C14N-B12/status' ausente".to_string(),
        })?;
    let fixture_gen = profile
        .pointer("/epistemic_state/fixture_generation")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/epistemic_state/fixture_generation' ausente".to_string(),
        })?;
    let freeze_state = profile
        .pointer("/epistemic_state/freeze")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| AosJsonC14nError::ProfileContractMismatch {
            detail: "campo '/epistemic_state/freeze' ausente".to_string(),
        })?;
    let implementation_state = profile
        .pointer("/epistemic_state/implementation")
        .and_then(serde_json::Value::as_str);
    let b12_unlocked = b12_status.contains("UNLOCKED") || b12_status.contains("AUTHORIZED");
    let b12_valid_state = b12_status == "CLOSED_VERIFIED" || b12_status.starts_with("BLOCKED_");
    let impl_forbidden_promotion = matches!(implementation_state, Some(s) if s != "NOT_AUTHORIZED")
        || (b12_status == "CLOSED_VERIFIED" && implementation_state != Some("NOT_AUTHORIZED"));
    if b12_unlocked
        || !b12_valid_state
        || fixture_gen != "NOT_AUTHORIZED"
        || freeze_state != "NOT_AUTHORIZED"
        || impl_forbidden_promotion
    {
        return Err(AosJsonC14nError::ProfileContractMismatch {
            detail: format!(
                "contradição epistêmica entre blockers_status.C14N-B12.status ('{b12_status}') e epistemic_state (fixture_generation='{fixture_gen}', implementation='{implementation_state:?}', freeze='{freeze_state}')"
            ),
        });
    }

    Ok(())
}

/// Canonicaliza bytes UTF-8 JSON segundo o perfil estrito `AOS-JSON-C14N-1`
/// (sem políticas adicionais de array conjunto — arrays preservam ordem).
pub fn canonicalize_aos_json_c14n_1(raw_bytes: &[u8]) -> Result<Vec<u8>, AosJsonC14nError> {
    let empty_policies = std::collections::BTreeMap::new();
    canonicalize_aos_json_c14n_1_with_array_policies(raw_bytes, &empty_policies)
}

/// Canonicaliza bytes UTF-8 JSON segundo o perfil estrito `AOS-JSON-C14N-1`,
/// aplicando políticas explícitas de array (conjunto vs sequência) por JSON Pointer.
pub fn canonicalize_aos_json_c14n_1_with_array_policies(
    raw_bytes: &[u8],
    array_policies: &std::collections::BTreeMap<String, AosJsonArrayPolicy>,
) -> Result<Vec<u8>, AosJsonC14nError> {
    if raw_bytes.starts_with(&[0xEF, 0xBB, 0xBF]) {
        return Err(AosJsonC14nError::Utf8BomForbidden);
    }
    let src = std::str::from_utf8(raw_bytes).map_err(|err| AosJsonC14nError::InvalidUtf8 {
        detail: err.to_string(),
    })?;

    let mut parser = StrictJsonC14nParser::new(src);
    parser.skip_ws();
    let mut value = parser.parse_value("", 0)?;
    parser.skip_ws();
    if !parser.is_eof() {
        return Err(AosJsonC14nError::TrailingBytes { offset: parser.pos });
    }

    apply_array_policies(&mut value, "", array_policies)?;

    let mut out = Vec::with_capacity(raw_bytes.len());
    serialize_c14n_value(&value, &mut out);
    Ok(out)
}

/// Calcula o digest SHA-256 em hexadecimal minúsculo (64 caracteres, sem prefixo `0x`)
/// sobre os bytes canônicos produzidos por `AOS-JSON-C14N-1` (§9).
pub fn sha256_aos_json_c14n_1_hex(canonical_bytes: &[u8]) -> String {
    sha256_bytes_hex(canonical_bytes)
}

/// Constrói o preimage binário de assinatura com enquadramento de domínio de `AOS-JSON-C14N-1` (§10):
///
/// `MAGIC || U16BE(len(DOMAIN)) || DOMAIN || U16BE(len(SIGNATURE_PROFILE)) || SIGNATURE_PROFILE || U16BE(len(CONTRACT_VERSION)) || CONTRACT_VERSION || PAYLOAD_DIGEST_32_BYTES`.
pub fn build_aos_ucf_signature_preimage(
    signature_profile: &str,
    payload_digest: &[u8; 32],
) -> Result<Vec<u8>, AosJsonC14nError> {
    build_aos_ucf_signature_preimage_custom(
        AOS_JSON_C14N_1_SIG_DOMAIN,
        signature_profile,
        AOS_JSON_C14N_1_CONTRACT_VERSION,
        payload_digest,
    )
}

/// Constrói o preimage binário de assinatura permitindo informar `domain` e `contract_version`
/// explicitamente (útil para testes negativos `C14N-T18` e `C14N-T19`).
pub fn build_aos_ucf_signature_preimage_custom(
    domain: &[u8],
    signature_profile: &str,
    contract_version: &[u8],
    payload_digest: &[u8; 32],
) -> Result<Vec<u8>, AosJsonC14nError> {
    if domain.is_empty() || !domain.is_ascii() {
        return Err(AosJsonC14nError::InvalidPreimageField {
            detail: "domain deve ser ASCII não vazio".to_string(),
        });
    }
    if signature_profile.is_empty() || !signature_profile.is_ascii() {
        return Err(AosJsonC14nError::InvalidPreimageField {
            detail: "signature_profile deve ser ASCII não vazio".to_string(),
        });
    }
    if contract_version.is_empty() || !contract_version.is_ascii() {
        return Err(AosJsonC14nError::InvalidPreimageField {
            detail: "contract_version deve ser ASCII não vazio".to_string(),
        });
    }
    let domain_len =
        u16::try_from(domain.len()).map_err(|_| AosJsonC14nError::InvalidPreimageField {
            detail: "domain excede limite U16BE".to_string(),
        })?;
    let profile_len = u16::try_from(signature_profile.len()).map_err(|_| {
        AosJsonC14nError::InvalidPreimageField {
            detail: "signature_profile excede limite U16BE".to_string(),
        }
    })?;
    let version_len = u16::try_from(contract_version.len()).map_err(|_| {
        AosJsonC14nError::InvalidPreimageField {
            detail: "contract_version excede limite U16BE".to_string(),
        }
    })?;

    let total_len = AOS_JSON_C14N_1_SIG_PREIMAGE_MAGIC.len()
        + 2
        + domain.len()
        + 2
        + signature_profile.len()
        + 2
        + contract_version.len()
        + 32;
    let mut out = Vec::with_capacity(total_len);
    out.extend_from_slice(AOS_JSON_C14N_1_SIG_PREIMAGE_MAGIC);
    out.extend_from_slice(&domain_len.to_be_bytes());
    out.extend_from_slice(domain);
    out.extend_from_slice(&profile_len.to_be_bytes());
    out.extend_from_slice(signature_profile.as_bytes());
    out.extend_from_slice(&version_len.to_be_bytes());
    out.extend_from_slice(contract_version);
    out.extend_from_slice(payload_digest);
    Ok(out)
}

#[derive(Debug, Clone, PartialEq, Eq)]
enum C14nJsonValue {
    Null,
    Bool(bool),
    UInt(u64),
    String(String),
    Array(Vec<C14nJsonValue>),
    Object(Vec<(String, C14nJsonValue)>),
}

struct StrictJsonC14nParser<'a> {
    src: &'a str,
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> StrictJsonC14nParser<'a> {
    fn new(src: &'a str) -> Self {
        Self {
            src,
            bytes: src.as_bytes(),
            pos: 0,
        }
    }

    fn is_eof(&self) -> bool {
        self.pos >= self.bytes.len()
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn skip_ws(&mut self) {
        while let Some(b) = self.peek() {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn parse_value(&mut self, path: &str, depth: usize) -> Result<C14nJsonValue, AosJsonC14nError> {
        if depth > AOS_JSON_C14N_1_MAX_DEPTH {
            return Err(AosJsonC14nError::MaxDepthExceeded {
                max: AOS_JSON_C14N_1_MAX_DEPTH,
            });
        }
        self.skip_ws();
        let Some(b) = self.peek() else {
            return Err(AosJsonC14nError::MalformedJson {
                offset: self.pos,
                detail: "fim inesperado da entrada JSON".to_string(),
            });
        };
        match b {
            b'{' => self.parse_object(path, depth + 1),
            b'[' => self.parse_array(path, depth + 1),
            b'"' => Ok(C14nJsonValue::String(self.parse_string(path)?)),
            b't' => {
                self.expect_literal(b"true")?;
                Ok(C14nJsonValue::Bool(true))
            }
            b'f' => {
                self.expect_literal(b"false")?;
                Ok(C14nJsonValue::Bool(false))
            }
            b'n' => {
                self.expect_literal(b"null")?;
                Ok(C14nJsonValue::Null)
            }
            b'-' | b'0'..=b'9' => self.parse_strict_uint(path),
            _ => {
                if self.src[self.pos..].starts_with("NaN")
                    || self.src[self.pos..].starts_with("Infinity")
                {
                    let token_end = self.scan_number_like_end();
                    let token = self.src[self.pos..token_end].to_string();
                    return Err(AosJsonC14nError::InvalidNumericToken {
                        path: display_pointer(path),
                        token,
                        detail: "NaN e Infinity são proibidos em AOS-JSON-C14N-1".to_string(),
                    });
                }
                Err(AosJsonC14nError::MalformedJson {
                    offset: self.pos,
                    detail: format!("caractere inesperado 0x{b:02x}"),
                })
            }
        }
    }

    fn expect_literal(&mut self, expected: &[u8]) -> Result<(), AosJsonC14nError> {
        if self.bytes[self.pos..].starts_with(expected) {
            self.pos += expected.len();
            Ok(())
        } else {
            Err(AosJsonC14nError::MalformedJson {
                offset: self.pos,
                detail: format!(
                    "literal esperado '{}'",
                    std::str::from_utf8(expected).unwrap_or("?")
                ),
            })
        }
    }

    fn parse_object(
        &mut self,
        path: &str,
        depth: usize,
    ) -> Result<C14nJsonValue, AosJsonC14nError> {
        self.pos += 1; // '{'
        self.skip_ws();
        let mut entries = Vec::new();
        let mut seen = std::collections::HashSet::new();

        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(C14nJsonValue::Object(entries));
        }

        loop {
            self.skip_ws();
            if self.peek() != Some(b'"') {
                return Err(AosJsonC14nError::MalformedJson {
                    offset: self.pos,
                    detail: "nome de propriedade deve ser string JSON".to_string(),
                });
            }
            let key = self.parse_string(path)?;
            let child_path = format!("{path}/{}", escape_json_pointer_token(&key));
            if !seen.insert(key.clone()) {
                return Err(AosJsonC14nError::DuplicateKey {
                    path: display_pointer(path),
                    key,
                });
            }
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(AosJsonC14nError::MalformedJson {
                    offset: self.pos,
                    detail: "esperado ':' após nome de propriedade".to_string(),
                });
            }
            self.pos += 1;
            let val = self.parse_value(&child_path, depth)?;
            entries.push((key, val));
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(AosJsonC14nError::MalformedJson {
                        offset: self.pos,
                        detail: "esperado ',' ou '}' no objeto JSON".to_string(),
                    });
                }
            }
        }
        Ok(C14nJsonValue::Object(entries))
    }

    fn parse_array(&mut self, path: &str, depth: usize) -> Result<C14nJsonValue, AosJsonC14nError> {
        self.pos += 1; // '['
        self.skip_ws();
        let mut items = Vec::new();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(C14nJsonValue::Array(items));
        }

        let mut idx = 0usize;
        loop {
            let child_path = format!("{path}/{idx}");
            let val = self.parse_value(&child_path, depth)?;
            items.push(val);
            idx += 1;
            self.skip_ws();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    break;
                }
                _ => {
                    return Err(AosJsonC14nError::MalformedJson {
                        offset: self.pos,
                        detail: "esperado ',' ou ']' no array JSON".to_string(),
                    });
                }
            }
        }
        Ok(C14nJsonValue::Array(items))
    }

    fn parse_string(&mut self, path: &str) -> Result<String, AosJsonC14nError> {
        self.pos += 1; // '"'
        let mut out = String::new();
        while !self.is_eof() {
            let b = self.bytes[self.pos];
            match b {
                b'"' => {
                    self.pos += 1;
                    if !unicode_normalization::is_nfc(&out) {
                        return Err(AosJsonC14nError::RejectedNonNfcString {
                            path: display_pointer(path),
                        });
                    }
                    return Ok(out);
                }
                b'\\' => {
                    self.pos += 1;
                    let esc_pos = self.pos;
                    let Some(esc) = self.peek() else {
                        return Err(AosJsonC14nError::MalformedJson {
                            offset: esc_pos,
                            detail: "escape JSON truncado".to_string(),
                        });
                    };
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000C}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let code_unit = self.parse_hex4()?;
                            if (0xD800..=0xDBFF).contains(&code_unit) {
                                // High surrogate: exige par low surrogate imediato \uXXXX.
                                if !self.bytes[self.pos..].starts_with(b"\\u") {
                                    return Err(AosJsonC14nError::InvalidUnicode {
                                        offset: esc_pos,
                                        detail: "surrogate alto isolado proibido".to_string(),
                                    });
                                }
                                self.pos += 2;
                                let low = self.parse_hex4()?;
                                if !(0xDC00..=0xDFFF).contains(&low) {
                                    return Err(AosJsonC14nError::InvalidUnicode {
                                        offset: esc_pos,
                                        detail: "par de surrogates inválido".to_string(),
                                    });
                                }
                                let scalar = 0x1_0000u32
                                    + ((u32::from(code_unit) - 0xD800) << 10)
                                    + (u32::from(low) - 0xDC00);
                                let ch = char::from_u32(scalar).ok_or_else(|| {
                                    AosJsonC14nError::InvalidUnicode {
                                        offset: esc_pos,
                                        detail: "code point fora do intervalo escalar Unicode"
                                            .to_string(),
                                    }
                                })?;
                                out.push(ch);
                            } else if (0xDC00..=0xDFFF).contains(&code_unit) {
                                return Err(AosJsonC14nError::InvalidUnicode {
                                    offset: esc_pos,
                                    detail: "surrogate baixo isolado proibido".to_string(),
                                });
                            } else {
                                let ch = char::from_u32(u32::from(code_unit)).ok_or_else(|| {
                                    AosJsonC14nError::InvalidUnicode {
                                        offset: esc_pos,
                                        detail: "code point BMP inválido".to_string(),
                                    }
                                })?;
                                out.push(ch);
                            }
                        }
                        other => {
                            return Err(AosJsonC14nError::MalformedJson {
                                offset: esc_pos,
                                detail: format!(
                                    "sequência de escape inválida '\\{}'",
                                    other as char
                                ),
                            });
                        }
                    }
                }
                0x00..=0x1F => {
                    return Err(AosJsonC14nError::MalformedJson {
                        offset: self.pos,
                        detail: format!(
                            "caractere de controle não escapado 0x{b:02x} proibido em string JSON"
                        ),
                    });
                }
                _ => {
                    let ch = self.src[self.pos..].chars().next().ok_or_else(|| {
                        AosJsonC14nError::MalformedJson {
                            offset: self.pos,
                            detail: "string JSON truncada".to_string(),
                        }
                    })?;
                    out.push(ch);
                    self.pos += ch.len_utf8();
                }
            }
        }
        Err(AosJsonC14nError::MalformedJson {
            offset: self.pos,
            detail: "string JSON sem aspas de fechamento".to_string(),
        })
    }

    fn parse_hex4(&mut self) -> Result<u16, AosJsonC14nError> {
        let start = self.pos;
        let Some(slice) = self.src.get(start..start + 4) else {
            return Err(AosJsonC14nError::InvalidUnicode {
                offset: start,
                detail: "escape \\uXXXX truncado".to_string(),
            });
        };
        let val = u16::from_str_radix(slice, 16).map_err(|_| AosJsonC14nError::InvalidUnicode {
            offset: start,
            detail: format!("escape hexadecimal inválido '\\u{slice}'"),
        })?;
        self.pos += 4;
        Ok(val)
    }

    fn scan_number_like_end(&self) -> usize {
        let mut end = self.pos;
        while end < self.bytes.len() {
            let b = self.bytes[end];
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n' | b',' | b']' | b'}') {
                break;
            }
            end += 1;
        }
        end
    }

    fn parse_strict_uint(&mut self, path: &str) -> Result<C14nJsonValue, AosJsonC14nError> {
        let start = self.pos;
        let end = self.scan_number_like_end();
        let token = &self.src[start..end];
        self.pos = end;

        if token.starts_with('-') {
            return Err(AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: "inteiros negativos e -0 são proibidos em AOS-JSON-C14N-1".to_string(),
            });
        }
        if token.contains('.') || token.contains('e') || token.contains('E') {
            return Err(AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: "floats e notação exponencial são proibidos em AOS-JSON-C14N-1".to_string(),
            });
        }
        if token.is_empty() || !token.bytes().all(|b| b.is_ascii_digit()) {
            return Err(AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: "token numérico não conforme com '0 | [1-9][0-9]*'".to_string(),
            });
        }
        if token.len() > 1 && token.starts_with('0') {
            return Err(AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: "zeros à esquerda são proibidos em AOS-JSON-C14N-1".to_string(),
            });
        }
        let val = token
            .parse::<u64>()
            .map_err(|_| AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: "overflow de inteiro".to_string(),
            })?;
        if val > AOS_JSON_C14N_1_SAFE_UINT_MAX {
            return Err(AosJsonC14nError::InvalidNumericToken {
                path: display_pointer(path),
                token: token.to_string(),
                detail: format!("inteiro excede o limite seguro {AOS_JSON_C14N_1_SAFE_UINT_MAX}"),
            });
        }
        Ok(C14nJsonValue::UInt(val))
    }
}

fn display_pointer(path: &str) -> String {
    if path.is_empty() {
        "/".to_string()
    } else {
        path.to_string()
    }
}

fn escape_json_pointer_token(token: &str) -> String {
    token.replace('~', "~0").replace('/', "~1")
}

fn cmp_utf16_unsigned(a: &str, b: &str) -> std::cmp::Ordering {
    a.encode_utf16().cmp(b.encode_utf16())
}

fn lookup_array_policy<'a>(
    path: &str,
    policies: &'a std::collections::BTreeMap<String, AosJsonArrayPolicy>,
) -> Option<&'a AosJsonArrayPolicy> {
    if let Some(exact) = policies.get(path) {
        return Some(exact);
    }
    let path_segs: Vec<&str> = path.split('/').collect();
    for (pattern, policy) in policies {
        if !pattern.contains('*') {
            continue;
        }
        let pat_segs: Vec<&str> = pattern.split('/').collect();
        if pat_segs.len() != path_segs.len() {
            continue;
        }
        let matches = pat_segs
            .iter()
            .zip(path_segs.iter())
            .all(|(p, s)| *p == "*" || p == s);
        if matches {
            return Some(policy);
        }
    }
    None
}

fn apply_array_policies(
    value: &mut C14nJsonValue,
    path: &str,
    policies: &std::collections::BTreeMap<String, AosJsonArrayPolicy>,
) -> Result<(), AosJsonC14nError> {
    match value {
        C14nJsonValue::Object(entries) => {
            for (k, v) in entries.iter_mut() {
                let child_path = format!("{path}/{}", escape_json_pointer_token(k));
                apply_array_policies(v, &child_path, policies)?;
            }
        }
        C14nJsonValue::Array(items) => {
            for (idx, item) in items.iter_mut().enumerate() {
                let child_path = format!("{path}/{idx}");
                apply_array_policies(item, &child_path, policies)?;
            }
            if let Some(policy) = lookup_array_policy(path, policies) {
                match policy {
                    AosJsonArrayPolicy::Preserve => {}
                    AosJsonArrayPolicy::SetOfStrings => {
                        let mut seen = std::collections::HashSet::with_capacity(items.len());
                        let mut keyed: Vec<(String, C14nJsonValue)> =
                            Vec::with_capacity(items.len());
                        for item in items.drain(..) {
                            let C14nJsonValue::String(ref s) = item else {
                                return Err(AosJsonC14nError::InvalidSetElement {
                                    path: display_pointer(path),
                                    detail: "esperado elemento string em conjunto de strings"
                                        .to_string(),
                                });
                            };
                            if !seen.insert(s.clone()) {
                                return Err(AosJsonC14nError::RejectedDuplicateSetMember {
                                    path: display_pointer(path),
                                    member: s.clone(),
                                });
                            }
                            keyed.push((s.clone(), item));
                        }
                        keyed.sort_by(|a, b| cmp_utf16_unsigned(&a.0, &b.0));
                        *items = keyed.into_iter().map(|(_, v)| v).collect();
                    }
                    AosJsonArrayPolicy::SetOfObjectsByKey(sort_key) => {
                        let mut seen = std::collections::HashSet::with_capacity(items.len());
                        let mut keyed: Vec<(String, C14nJsonValue)> =
                            Vec::with_capacity(items.len());
                        for item in items.drain(..) {
                            let C14nJsonValue::Object(ref fields) = item else {
                                return Err(AosJsonC14nError::InvalidSetElement {
                                    path: display_pointer(path),
                                    detail: format!(
                                        "esperado objeto com chave '{sort_key}' em catálogo"
                                    ),
                                });
                            };
                            let id_str = fields
                                .iter()
                                .find(|(k, _)| k == sort_key)
                                .and_then(|(_, v)| match v {
                                    C14nJsonValue::String(s) => Some(s.clone()),
                                    _ => None,
                                })
                                .ok_or_else(|| AosJsonC14nError::InvalidSetElement {
                                    path: display_pointer(path),
                                    detail: format!(
                                        "chave de ordenação '{sort_key}' ausente ou não string"
                                    ),
                                })?;
                            if !seen.insert(id_str.clone()) {
                                return Err(AosJsonC14nError::RejectedDuplicateSetMember {
                                    path: display_pointer(path),
                                    member: id_str,
                                });
                            }
                            keyed.push((id_str, item));
                        }
                        keyed.sort_by(|a, b| cmp_utf16_unsigned(&a.0, &b.0));
                        *items = keyed.into_iter().map(|(_, v)| v).collect();
                    }
                }
            }
        }
        _ => {}
    }
    Ok(())
}

fn serialize_c14n_string(s: &str, out: &mut Vec<u8>) {
    out.push(b'"');
    for ch in s.chars() {
        match ch {
            '"' => out.extend_from_slice(b"\\\""),
            '\\' => out.extend_from_slice(b"\\\\"),
            '\u{0008}' => out.extend_from_slice(b"\\b"),
            '\t' => out.extend_from_slice(b"\\t"),
            '\n' => out.extend_from_slice(b"\\n"),
            '\u{000C}' => out.extend_from_slice(b"\\f"),
            '\r' => out.extend_from_slice(b"\\r"),
            c if (c as u32) < 0x20 => {
                let escaped = format!("\\u{:04x}", c as u32);
                out.extend_from_slice(escaped.as_bytes());
            }
            c => {
                let mut buf = [0u8; 4];
                out.extend_from_slice(c.encode_utf8(&mut buf).as_bytes());
            }
        }
    }
    out.push(b'"');
}

fn serialize_c14n_value(value: &C14nJsonValue, out: &mut Vec<u8>) {
    match value {
        C14nJsonValue::Null => out.extend_from_slice(b"null"),
        C14nJsonValue::Bool(true) => out.extend_from_slice(b"true"),
        C14nJsonValue::Bool(false) => out.extend_from_slice(b"false"),
        C14nJsonValue::UInt(n) => out.extend_from_slice(n.to_string().as_bytes()),
        C14nJsonValue::String(s) => serialize_c14n_string(s, out),
        C14nJsonValue::Array(items) => {
            out.push(b'[');
            for (idx, item) in items.iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serialize_c14n_value(item, out);
            }
            out.push(b']');
        }
        C14nJsonValue::Object(entries) => {
            let mut sorted: Vec<(&str, &C14nJsonValue)> =
                entries.iter().map(|(k, v)| (k.as_str(), v)).collect();
            sorted.sort_by(|a, b| cmp_utf16_unsigned(a.0, b.0));
            out.push(b'{');
            for (idx, (k, v)) in sorted.into_iter().enumerate() {
                if idx > 0 {
                    out.push(b',');
                }
                serialize_c14n_string(k, out);
                out.push(b':');
                serialize_c14n_value(v, out);
            }
            out.push(b'}');
        }
    }
}
