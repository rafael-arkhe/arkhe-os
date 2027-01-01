//! Contratos e interfaces de perfil criptográfico PQC híbrido (`Ed25519 + ML-DSA-65`),
//! política de transição pós-2028 (`AOS-PQC-TRANSITION-POLICY-v0.1`) e transporte mTLS
//! híbrido (`rustls` + `X25519MLKEM768` / TLS 1.3).
//!
//! Este módulo é estritamente aditivo em relação ao Gate G0 (`AOS-AUTH-001`,
//! `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e não promove nem altera nenhuma trava
//! epistêmica (`SPECIFIED_DRAFT` / `FREEZE_NOT_AUTHORIZED` / `IMPLEMENTATION = NOT_AUTHORIZED`).

#![deny(unsafe_code)]

use std::fmt;

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Identificador normativo da política de transição PQC consumida em modo somente leitura.
pub const AOS_PQC_TRANSITION_POLICY_ID: &str = "AOS-PQC-TRANSITION-POLICY-v0.1";

/// Data de corte normativa ISO 8601 a partir da qual `Ed25519` isolado é proibido para assinatura.
pub const PQC_CUTOFF_DATE: &str = "2028-01-01";

/// Identificador IANA/rustls do grupo híbrido KEM obrigatório em modo PQC estrito.
pub const PQC_HYBRID_KEM_GROUP_NAME: &str = "X25519MLKEM768";

/// Perfil criptográfico de assinatura suportado pela camada aditiva PQC do Arkhe-OS.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PqcSignatureProfile {
    /// Perfil legado Ed25519 isolado (somente leitura/retrocompatibilidade de registros históricos Gate G0).
    #[serde(rename = "ED25519")]
    Ed25519Legacy,
    /// Perfil híbrido obrigatório: Ed25519 + ML-DSA-65 (FIPS 204), ambos obrigatórios fail-closed.
    #[serde(rename = "HYBRID_ED25519_ML_DSA_65")]
    HybridEd25519MlDsa65,
    /// Perfil puramente pós-quântico ML-DSA-65 (FIPS 204).
    #[serde(rename = "ML_DSA_65")]
    MlDsa65,
}

impl PqcSignatureProfile {
    /// Representação canônica alinhada a `AOS-PQC-TRANSITION-POLICY-v0.1` e `AOS-JSON-C14N-1`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Ed25519Legacy => "ED25519",
            Self::HybridEd25519MlDsa65 => "HYBRID_ED25519_ML_DSA_65",
            Self::MlDsa65 => "ML_DSA_65",
        }
    }

    /// Indica se o perfil satisfaz a exigência pós-quântica pós-2028.
    #[must_use]
    pub const fn is_pqc_compliant(self) -> bool {
        matches!(self, Self::HybridEd25519MlDsa65 | Self::MlDsa65)
    }
}

impl fmt::Display for PqcSignatureProfile {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Modo de aplicação da política de transição PQC (`AOS-PQC-TRANSITION-POLICY-v0.1`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PqcPolicyMode {
    /// Modo de transição/compatibilidade: permite leitura/verificação de registros históricos Gate G0
    /// (`Ed25519Legacy`), além dos perfis `HybridEd25519MlDsa65` e `MlDsa65`.
    #[default]
    LegacyCompatible,
    /// Modo estrito pós-2028 (`pqc_strict`): rejeita fail-closed `Ed25519Legacy` isolado tanto em
    /// assinatura quanto em verificação, aceitando apenas `HybridEd25519MlDsa65` ou `MlDsa65`.
    PqcStrictPost2028,
}

/// Taxonomia de erros *fail-closed* para operações de assinatura PQC e transporte mTLS híbrido.
#[derive(Debug, Error, Clone, PartialEq, Eq)]
pub enum PqcError {
    /// Contexto FIPS 204 vazio é explicitamente proibido (fail-closed).
    #[error("ERR_PQC_EMPTY_FIPS204_CONTEXT: contexto de domínio FIPS 204 não pode ser vazio")]
    EmptyFips204Context,

    /// Contexto FIPS 204 excedeu o teto normativo de 255 bytes.
    #[error("ERR_PQC_CONTEXT_TOO_LONG: contexto FIPS 204 de {actual} bytes excede o máximo de {max} bytes")]
    ContextTooLong { max: usize, actual: usize },

    /// Tentativa de usar `Ed25519Legacy` isolado sob política `PqcStrictPost2028`.
    #[error("ED25519_SIGN_DISALLOWED_POST_2028: perfil Ed25519 isolado rejeitado fail-closed em '{operation}' sob política pqc_strict pós-2028")]
    Ed25519LegacyDisallowedPost2028 { operation: &'static str },

    /// Componente obrigatório ausente no envelope de assinatura.
    #[error("ERR_PQC_MISSING_COMPONENT: componente obrigatório '{component}' ausente para o perfil {profile}")]
    MissingSignatureComponent {
        profile: PqcSignatureProfile,
        component: &'static str,
    },

    /// Divergência de contexto FIPS 204 entre o envelope e o domínio esperado.
    #[error("ERR_PQC_CONTEXT_MISMATCH: contexto FIPS 204 divergente do domínio esperado")]
    Fips204ContextMismatch,

    /// Chave pública inválida ou com comprimento divergente.
    #[error("ERR_PQC_INVALID_PUBLIC_KEY ({algorithm}): {detail}")]
    InvalidPublicKey {
        algorithm: &'static str,
        detail: String,
    },

    /// Assinatura inválida, adulterada ou com comprimento divergente.
    #[error("ERR_PQC_INVALID_SIGNATURE ({algorithm}): {detail}")]
    InvalidSignature {
        algorithm: &'static str,
        detail: String,
    },

    /// Downgrade de protocolo TLS ou grupo KEM detectado em modo PQC híbrido.
    #[error(
        "ERR_PQC_TLS_DOWNGRADE_REJECTED: esperado '{expected}', rejeitado fail-closed: {detail}"
    )]
    TlsDowngradeRejected {
        expected: &'static str,
        detail: String,
    },

    /// Domínio de confiança SPIFFE inválido.
    #[error("ERR_PQC_INVALID_SPIFFE_DOMAIN: {detail}")]
    InvalidSpiffeTrustDomain { detail: String },

    /// Erro ao construir configuração `rustls` mTLS/TLS 1.3.
    #[error("ERR_PQC_TLS_CONFIG: {detail}")]
    TlsConfigError { detail: String },
}

/// Pacote aditivo de assinatura criptográfica com suporte a `Ed25519Legacy`,
/// `HybridEd25519MlDsa65` e `MlDsa65`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcSignatureBundle {
    /// Perfil criptográfico declarado pelo assinante.
    pub profile: PqcSignatureProfile,
    /// Contexto explícito de domínio FIPS 204 (obrigatório e não vazio para ML-DSA-65 e híbrido).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fips204_context: Option<Vec<u8>>,
    /// Chave pública Ed25519 (32 bytes), presente em `Ed25519Legacy` e `HybridEd25519MlDsa65`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_public_key: Option<[u8; 32]>,
    /// Assinatura Ed25519 (64 bytes), presente em `Ed25519Legacy` e `HybridEd25519MlDsa65`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ed25519_signature: Option<Vec<u8>>,
    /// Chave pública ML-DSA-65 (1952 bytes), presente em `HybridEd25519MlDsa65` e `MlDsa65`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_public_key: Option<Vec<u8>>,
    /// Assinatura ML-DSA-65 (3309 bytes), presente em `HybridEd25519MlDsa65` e `MlDsa65`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ml_dsa_65_signature: Option<Vec<u8>>,
}

/// Contrato de verificação de pacotes de assinatura PQC sob uma política de transição.
pub trait PqcSignatureVerifier {
    /// Verifica *fail-closed* `bundle` sobre `payload` exigindo `expected_fips204_context`
    /// para perfis ML-DSA-65 e respeitando `policy`.
    fn verify_bundle(
        &self,
        bundle: &PqcSignatureBundle,
        policy: PqcPolicyMode,
        payload: &[u8],
        expected_fips204_context: &[u8],
    ) -> Result<(), PqcError>;
}

/// Modo de negociação KEM híbrido PQC para conexões `rustls` / mTLS SPIFFE.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum PqcTlsMode {
    /// TLS 1.3 preferindo `X25519MLKEM768`, permitindo interoperabilidade de transição com grupos clássicos.
    HybridPqcPreferred,
    /// TLS 1.3 estrito com `kx_groups = [X25519MLKEM768]`: rejeita fail-closed qualquer downgrade clássico ou TLS < 1.3.
    #[default]
    HybridPqcStrict,
}

/// Perfil normativo de configuração mTLS SPIFFE com KEM híbrido PQC (`X25519MLKEM768` / TLS 1.3).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PqcMtlsProfile {
    /// Modo de exigência do KEM híbrido PQC (`HybridPqcStrict` ou `HybridPqcPreferred`).
    pub mode: PqcTlsMode,
    /// Domínio de confiança SPIFFE canônico (ex.: `spiffe://arkhe.prod`).
    pub spiffe_trust_domain: String,
    /// Exige autenticação mútua (mTLS) com certificado de cliente obrigatório.
    pub require_client_auth: bool,
}

impl PqcMtlsProfile {
    /// Constrói um perfil mTLS SPIFFE estrito (`HybridPqcStrict` + autenticação mútua obrigatória).
    #[must_use]
    pub fn strict_spiffe(spiffe_trust_domain: impl Into<String>) -> Self {
        Self {
            mode: PqcTlsMode::HybridPqcStrict,
            spiffe_trust_domain: spiffe_trust_domain.into(),
            require_client_auth: true,
        }
    }

    /// Valida *fail-closed* a sintaxe do domínio de confiança SPIFFE.
    pub fn validate(&self) -> Result<(), PqcError> {
        let domain = self.spiffe_trust_domain.trim();
        let Some(rest) = domain.strip_prefix("spiffe://") else {
            return Err(PqcError::InvalidSpiffeTrustDomain {
                detail: format!("domínio SPIFFE deve iniciar com 'spiffe://', recebido '{domain}'"),
            });
        };
        if rest.is_empty() || rest.contains(char::is_whitespace) {
            return Err(PqcError::InvalidSpiffeTrustDomain {
                detail: format!("domínio SPIFFE inválido ou vazio: '{domain}'"),
            });
        }
        Ok(())
    }
}
