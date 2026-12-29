//! Canonicalização determinística `USF-CANON-1` delegada ao SSOT `usf-contracts::canon`.
//!
//! Toda a lógica de validação estrita (`USF-CANON-1`), serialização **RFC 8785 (JCS)**
//! e cálculo de digest `SHA-256` é provida diretamente por
//! `rafael-arkhe/arkhe-chain/kernel/usf-contracts` (`usf_contracts::canon`).
//!
//! Este módulo mantém apenas a adaptação de fronteira para `UsfError` e os modos de
//! canonicalização do runtime OS (`CanonicalizationMode`, prefixo `sha256:<64 hex>`).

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
/// Digest SHA-256 de referência do CDDL canônico (`cddl/aos-core-v0.1.cddl`).
pub const AOS_CDDL_REFERENCE_SHA256: &str =
    "07a3dbbb957011c365ba2316995ad5304fdca78c2f435556ec9ab45722a1d033";
/// Perfil canônico de codificação CBOR determinística (RFC 8949 §4.2.1).
pub const AOS_CBOR_PROFILE: &str = "AOS-CBOR-C14N-1";
/// Algoritmo COSE para EdDSA (Ed25519 puro, RFC 9052 / RFC 8152).
pub const AOS_COSE_ALG_EDDSA: i64 = -8;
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

/// Valida que o esquema CDDL canônico `docs/contracts/aos-core-v0.1.cddl` contém
/// todos os contratos normativos obrigatórios, a referência `cddl_sha256`,
/// a reconciliação do External AAD, os estados epistêmicos obrigatórios e os
/// campos canônicos atualizados (`resource-scope` 8: `id128`, `effect-record`
/// 28 campos com 22: `idempotency-scope` e 28: `record_digest`, `external-status-query`
/// 10, `external-status-response` 14 e `fixture-envelope`).
pub fn validate_aos_cddl_contract(cddl: &str) -> Result<(), AosConformanceError> {
    const REQUIRED_MARKERS: &[&str] = &[
        AOS_CONFORMANCE_PACKAGE_VERSION,
        AOS_CDDL_REFERENCE_PATH,
        AOS_CDDL_REFERENCE_SHA256,
        AOS_CBOR_PROFILE,
        AOS_COSE_EXTERNAL_AAD_HEX,
        "ARKHE-AOS-AUTH-001-v1",
        AOS_COSE_LEGACY_DRAFT_AAD,
        "ARKHE/AOS-EFFECT/RECORD/v1",
        AOS_EPISTEMIC_STATUS,
        AOS_EPISTEMIC_CDDL,
        AOS_EPISTEMIC_IMPLEMENTATION,
        AOS_EPISTEMIC_FREEZE,
        "AOS-MICROKERNEL",
        "seL4",
        "aos-cose-sign1 =",
        "resource-scope =",
        "8 => id128,",
        "9 => uint,",
        "capability-payload =",
        "revocation-snapshot =",
        "idempotency-scope =",
        "effect-record =",
        "22 => idempotency-scope,",
        "28 => digest256,",
        "effect-checkpoint =",
        "external-status-query =",
        "10 => digest256,",
        "external-status-response =",
        "14 => digest256,",
        "fixture-envelope =",
    ];
    for marker in REQUIRED_MARKERS {
        if !cddl.contains(marker) {
            return Err(AosConformanceError::CddlContractIncomplete {
                detail: format!("marcador normativo ausente no CDDL: '{marker}'"),
            });
        }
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
