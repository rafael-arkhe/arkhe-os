//! Contratos e interfaces de perfil criptográfico PQC híbrido (`Ed25519 + ML-DSA-65`),
//! política de transição pós-2028 (`AOS-PQC-TRANSITION-POLICY-v0.1`) e transporte mTLS
//! híbrido (`rustls` + `X25519MLKEM768` / TLS 1.3).
//!
//! Este módulo é estritamente aditivo em relação ao Gate G0 (`AOS-AUTH-001`,
//! `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e não promove nem altera nenhuma trava
//! epistêmica (`SPECIFIED_DRAFT` / `FREEZE_NOT_AUTHORIZED` / `IMPLEMENTATION = NOT_AUTHORIZED`).

#![deny(unsafe_code)]

use std::fmt;
use std::sync::Arc;

use arkhe_pqc_core::{
    keygen_ml_dsa_65_from_seed, verify_ml_dsa_65, MAX_FIPS204_CONTEXT_LEN, ML_DSA_65_PK_LEN,
    ML_DSA_65_SIG_LEN,
};
use ed25519_dalek::{Signature as EdSignature, Signer as _, SigningKey, VerifyingKey};
use rustls::crypto::aws_lc_rs;
use rustls::crypto::CryptoProvider;
use rustls::server::WebPkiClientVerifier;
use rustls::{ClientConfig, NamedGroup, ProtocolVersion, RootCertStore, ServerConfig};
use rustls_pki_types::{CertificateDer, PrivateKeyDer};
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

/// Valida *fail-closed* que o contexto de domínio FIPS 204 não é vazio nem excede 255 bytes.
pub fn validate_fips204_context(context: &[u8]) -> Result<(), PqcError> {
    if context.is_empty() {
        return Err(PqcError::EmptyFips204Context);
    }
    if context.len() > MAX_FIPS204_CONTEXT_LEN {
        return Err(PqcError::ContextTooLong {
            max: MAX_FIPS204_CONTEXT_LEN,
            actual: context.len(),
        });
    }
    Ok(())
}

/// Assina deterministicamente `payload` sob o perfil criptográfico `profile` e política `policy`.
///
/// Regras fail-closed:
/// - Em [`PqcPolicyMode::PqcStrictPost2028`], `Ed25519Legacy` é rejeitado com
///   [`PqcError::Ed25519LegacyDisallowedPost2028`].
/// - Para `HybridEd25519MlDsa65` e `MlDsa65`, `fips204_context` deve ser não vazio e `<= 255` bytes.
/// - Para `HybridEd25519MlDsa65`, ambas as sementes (`ed25519_seed` e `ml_dsa_65_seed`) são obrigatórias.
pub fn sign_with_profile(
    profile: PqcSignatureProfile,
    policy: PqcPolicyMode,
    payload: &[u8],
    fips204_context: Option<&[u8]>,
    ed25519_seed: Option<&[u8; 32]>,
    ml_dsa_65_seed: Option<&[u8; 32]>,
) -> Result<PqcSignatureBundle, PqcError> {
    if matches!(policy, PqcPolicyMode::PqcStrictPost2028)
        && matches!(profile, PqcSignatureProfile::Ed25519Legacy)
    {
        return Err(PqcError::Ed25519LegacyDisallowedPost2028 { operation: "sign" });
    }

    match profile {
        PqcSignatureProfile::Ed25519Legacy => {
            let seed = ed25519_seed.ok_or(PqcError::MissingSignatureComponent {
                profile,
                component: "ed25519_seed",
            })?;
            let sk = SigningKey::from_bytes(seed);
            let pk = sk.verifying_key().to_bytes();
            let sig = sk.sign(payload).to_bytes().to_vec();
            Ok(PqcSignatureBundle {
                profile,
                fips204_context: None,
                ed25519_public_key: Some(pk),
                ed25519_signature: Some(sig),
                ml_dsa_65_public_key: None,
                ml_dsa_65_signature: None,
            })
        }
        PqcSignatureProfile::HybridEd25519MlDsa65 => {
            let ctx = fips204_context.ok_or(PqcError::EmptyFips204Context)?;
            validate_fips204_context(ctx)?;
            let ed_seed = ed25519_seed.ok_or(PqcError::MissingSignatureComponent {
                profile,
                component: "ed25519_seed",
            })?;
            let pqc_seed = ml_dsa_65_seed.ok_or(PqcError::MissingSignatureComponent {
                profile,
                component: "ml_dsa_65_seed",
            })?;

            let ed_sk = SigningKey::from_bytes(ed_seed);
            let ed_pk = ed_sk.verifying_key().to_bytes();
            let ed_sig = ed_sk.sign(payload).to_bytes().to_vec();

            let (pqc_pk, pqc_sk) = keygen_ml_dsa_65_from_seed(pqc_seed);
            let pqc_sig = pqc_sk
                .sign_deterministic(payload, ctx)
                .map_err(|err| PqcError::InvalidSignature {
                    algorithm: "ML-DSA-65",
                    detail: err.to_string(),
                })?
                .to_vec();

            Ok(PqcSignatureBundle {
                profile,
                fips204_context: Some(ctx.to_vec()),
                ed25519_public_key: Some(ed_pk),
                ed25519_signature: Some(ed_sig),
                ml_dsa_65_public_key: Some(pqc_pk.to_bytes().to_vec()),
                ml_dsa_65_signature: Some(pqc_sig),
            })
        }
        PqcSignatureProfile::MlDsa65 => {
            let ctx = fips204_context.ok_or(PqcError::EmptyFips204Context)?;
            validate_fips204_context(ctx)?;
            let pqc_seed = ml_dsa_65_seed.ok_or(PqcError::MissingSignatureComponent {
                profile,
                component: "ml_dsa_65_seed",
            })?;

            let (pqc_pk, pqc_sk) = keygen_ml_dsa_65_from_seed(pqc_seed);
            let pqc_sig = pqc_sk
                .sign_deterministic(payload, ctx)
                .map_err(|err| PqcError::InvalidSignature {
                    algorithm: "ML-DSA-65",
                    detail: err.to_string(),
                })?
                .to_vec();

            Ok(PqcSignatureBundle {
                profile,
                fips204_context: Some(ctx.to_vec()),
                ed25519_public_key: None,
                ed25519_signature: None,
                ml_dsa_65_public_key: Some(pqc_pk.to_bytes().to_vec()),
                ml_dsa_65_signature: Some(pqc_sig),
            })
        }
    }
}

fn verify_ed25519_component(
    pk_bytes: &[u8; 32],
    payload: &[u8],
    sig_bytes: &[u8],
) -> Result<(), PqcError> {
    if sig_bytes.len() != 64 {
        return Err(PqcError::InvalidSignature {
            algorithm: "Ed25519",
            detail: format!(
                "assinatura Ed25519 deve ter 64 bytes, recebido {}",
                sig_bytes.len()
            ),
        });
    }
    let vk = VerifyingKey::from_bytes(pk_bytes).map_err(|err| PqcError::InvalidPublicKey {
        algorithm: "Ed25519",
        detail: err.to_string(),
    })?;
    let mut arr = [0u8; 64];
    arr.copy_from_slice(sig_bytes);
    let sig = EdSignature::from_bytes(&arr);
    vk.verify_strict(payload, &sig)
        .map_err(|err| PqcError::InvalidSignature {
            algorithm: "Ed25519",
            detail: err.to_string(),
        })
}

fn verify_ml_dsa_65_component(
    pk_bytes: &[u8],
    payload: &[u8],
    sig_bytes: &[u8],
    context: &[u8],
) -> Result<(), PqcError> {
    validate_fips204_context(context)?;
    if pk_bytes.len() != ML_DSA_65_PK_LEN {
        return Err(PqcError::InvalidPublicKey {
            algorithm: "ML-DSA-65",
            detail: format!(
                "chave pública ML-DSA-65 deve ter {ML_DSA_65_PK_LEN} bytes, recebido {}",
                pk_bytes.len()
            ),
        });
    }
    if sig_bytes.len() != ML_DSA_65_SIG_LEN {
        return Err(PqcError::InvalidSignature {
            algorithm: "ML-DSA-65",
            detail: format!(
                "assinatura ML-DSA-65 deve ter {ML_DSA_65_SIG_LEN} bytes, recebido {}",
                sig_bytes.len()
            ),
        });
    }
    verify_ml_dsa_65(pk_bytes, payload, sig_bytes, context).map_err(|err| {
        PqcError::InvalidSignature {
            algorithm: "ML-DSA-65",
            detail: err.to_string(),
        }
    })
}

/// Verifica *fail-closed* um [`PqcSignatureBundle`] sobre `payload` respeitando `policy`.
///
/// - Sob [`PqcPolicyMode::PqcStrictPost2028`], `Ed25519Legacy` falha fechado com
///   [`PqcError::Ed25519LegacyDisallowedPost2028`].
/// - Em `HybridEd25519MlDsa65`, **ambas** as assinaturas (Ed25519 e ML-DSA-65) são
///   obrigatórias e verificadas contra `payload`; qualquer ausência ou adulteração falha fechado.
/// - Para `HybridEd25519MlDsa65` e `MlDsa65`, `expected_fips204_context` deve ser não vazio
///   e coincidir exatamente com `bundle.fips204_context`.
pub fn verify_with_policy(
    bundle: &PqcSignatureBundle,
    policy: PqcPolicyMode,
    payload: &[u8],
    expected_fips204_context: &[u8],
) -> Result<(), PqcError> {
    if matches!(policy, PqcPolicyMode::PqcStrictPost2028)
        && matches!(bundle.profile, PqcSignatureProfile::Ed25519Legacy)
    {
        return Err(PqcError::Ed25519LegacyDisallowedPost2028 {
            operation: "verify",
        });
    }

    match bundle.profile {
        PqcSignatureProfile::Ed25519Legacy => {
            let pk =
                bundle
                    .ed25519_public_key
                    .as_ref()
                    .ok_or(PqcError::MissingSignatureComponent {
                        profile: bundle.profile,
                        component: "ed25519_public_key",
                    })?;
            let sig =
                bundle
                    .ed25519_signature
                    .as_deref()
                    .ok_or(PqcError::MissingSignatureComponent {
                        profile: bundle.profile,
                        component: "ed25519_signature",
                    })?;
            verify_ed25519_component(pk, payload, sig)
        }
        PqcSignatureProfile::HybridEd25519MlDsa65 => {
            validate_fips204_context(expected_fips204_context)?;
            let bundle_ctx = bundle
                .fips204_context
                .as_deref()
                .ok_or(PqcError::EmptyFips204Context)?;
            validate_fips204_context(bundle_ctx)?;
            if bundle_ctx != expected_fips204_context {
                return Err(PqcError::Fips204ContextMismatch);
            }

            let ed_pk =
                bundle
                    .ed25519_public_key
                    .as_ref()
                    .ok_or(PqcError::MissingSignatureComponent {
                        profile: bundle.profile,
                        component: "ed25519_public_key",
                    })?;
            let ed_sig =
                bundle
                    .ed25519_signature
                    .as_deref()
                    .ok_or(PqcError::MissingSignatureComponent {
                        profile: bundle.profile,
                        component: "ed25519_signature",
                    })?;
            let pqc_pk = bundle.ml_dsa_65_public_key.as_deref().ok_or(
                PqcError::MissingSignatureComponent {
                    profile: bundle.profile,
                    component: "ml_dsa_65_public_key",
                },
            )?;
            let pqc_sig = bundle.ml_dsa_65_signature.as_deref().ok_or(
                PqcError::MissingSignatureComponent {
                    profile: bundle.profile,
                    component: "ml_dsa_65_signature",
                },
            )?;

            verify_ed25519_component(ed_pk, payload, ed_sig)?;
            verify_ml_dsa_65_component(pqc_pk, payload, pqc_sig, expected_fips204_context)?;
            Ok(())
        }
        PqcSignatureProfile::MlDsa65 => {
            validate_fips204_context(expected_fips204_context)?;
            let bundle_ctx = bundle
                .fips204_context
                .as_deref()
                .ok_or(PqcError::EmptyFips204Context)?;
            validate_fips204_context(bundle_ctx)?;
            if bundle_ctx != expected_fips204_context {
                return Err(PqcError::Fips204ContextMismatch);
            }

            let pqc_pk = bundle.ml_dsa_65_public_key.as_deref().ok_or(
                PqcError::MissingSignatureComponent {
                    profile: bundle.profile,
                    component: "ml_dsa_65_public_key",
                },
            )?;
            let pqc_sig = bundle.ml_dsa_65_signature.as_deref().ok_or(
                PqcError::MissingSignatureComponent {
                    profile: bundle.profile,
                    component: "ml_dsa_65_signature",
                },
            )?;

            verify_ml_dsa_65_component(pqc_pk, payload, pqc_sig, expected_fips204_context)
        }
    }
}

/// Implementação padrão do verificador de pacotes PQC baseada em `ed25519-dalek` e `arkhe-pqc-core`.
#[derive(Debug, Default, Clone, Copy)]
pub struct DefaultPqcSignatureVerifier;

impl PqcSignatureVerifier for DefaultPqcSignatureVerifier {
    fn verify_bundle(
        &self,
        bundle: &PqcSignatureBundle,
        policy: PqcPolicyMode,
        payload: &[u8],
        expected_fips204_context: &[u8],
    ) -> Result<(), PqcError> {
        verify_with_policy(bundle, policy, payload, expected_fips204_context)
    }
}

/// Constrói um [`CryptoProvider`] `rustls` (`aws-lc-rs`) configurado para KEM híbrido PQC (`X25519MLKEM768`).
///
/// - Em [`PqcTlsMode::HybridPqcStrict`], restringe `kx_groups` exclusivamente a
///   `[aws_lc_rs::kx_group::X25519MLKEM768]`, tornando impossível o downgrade silencioso para
///   grupos clássicos (`X25519`, `secp256r1`, `secp384r1`) durante o handshake TLS 1.3.
/// - Em [`PqcTlsMode::HybridPqcPreferred`], prioriza `X25519MLKEM768` na primeira posição,
///   mantendo os demais grupos padrão apenas para interoperabilidade de transição.
#[must_use]
pub fn pqc_crypto_provider(mode: PqcTlsMode) -> Arc<CryptoProvider> {
    let mut provider = aws_lc_rs::default_provider();
    match mode {
        PqcTlsMode::HybridPqcStrict => {
            provider.kx_groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
        }
        PqcTlsMode::HybridPqcPreferred => {
            let mut groups = vec![aws_lc_rs::kx_group::X25519MLKEM768];
            for group in aws_lc_rs::DEFAULT_KX_GROUPS {
                if group.name() != NamedGroup::X25519MLKEM768 {
                    groups.push(*group);
                }
            }
            provider.kx_groups = groups;
        }
    }
    Arc::new(provider)
}

/// Constrói um [`ClientConfig`] `rustls` endurecido para TLS 1.3 + KEM híbrido PQC (`X25519MLKEM768`)
/// e autenticação mútua (mTLS SPIFFE) quando `profile.require_client_auth` estiver ativo.
pub fn build_pqc_client_config(
    profile: &PqcMtlsProfile,
    root_certs: RootCertStore,
    client_identity: Option<(Vec<CertificateDer<'static>>, PrivateKeyDer<'static>)>,
) -> Result<ClientConfig, PqcError> {
    profile.validate()?;
    let provider = pqc_crypto_provider(profile.mode);
    let builder = ClientConfig::builder_with_provider(provider)
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| PqcError::TlsConfigError {
            detail: format!("falha ao fixar TLS 1.3 no cliente PQC: {err}"),
        })?
        .with_root_certificates(root_certs);

    if profile.require_client_auth {
        let (cert_chain, private_key) =
            client_identity.ok_or_else(|| PqcError::TlsConfigError {
                detail: "mTLS SPIFFE exige identidade de cliente (certificado e chave privada)"
                    .to_string(),
            })?;
        builder
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|err| PqcError::TlsConfigError {
                detail: format!("falha ao configurar certificado de cliente mTLS: {err}"),
            })
    } else if let Some((cert_chain, private_key)) = client_identity {
        builder
            .with_client_auth_cert(cert_chain, private_key)
            .map_err(|err| PqcError::TlsConfigError {
                detail: format!("falha ao configurar certificado de cliente TLS: {err}"),
            })
    } else {
        Ok(builder.with_no_client_auth())
    }
}

/// Constrói um [`ServerConfig`] `rustls` endurecido para TLS 1.3 + KEM híbrido PQC (`X25519MLKEM768`)
/// e autenticação mútua (mTLS SPIFFE) quando `profile.require_client_auth` estiver ativo.
pub fn build_pqc_server_config(
    profile: &PqcMtlsProfile,
    client_roots: Option<RootCertStore>,
    server_certs: Vec<CertificateDer<'static>>,
    server_key: PrivateKeyDer<'static>,
) -> Result<ServerConfig, PqcError> {
    profile.validate()?;
    let provider = pqc_crypto_provider(profile.mode);
    let builder = ServerConfig::builder_with_provider(Arc::clone(&provider))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .map_err(|err| PqcError::TlsConfigError {
            detail: format!("falha ao fixar TLS 1.3 no servidor PQC: {err}"),
        })?;

    let builder = if profile.require_client_auth {
        let roots = client_roots.ok_or_else(|| PqcError::TlsConfigError {
            detail: "mTLS SPIFFE exige RootCertStore de clientes para verificação mútua"
                .to_string(),
        })?;
        let verifier = WebPkiClientVerifier::builder_with_provider(Arc::new(roots), provider)
            .build()
            .map_err(|err| PqcError::TlsConfigError {
                detail: format!("falha ao construir verificador WebPKI mTLS: {err}"),
            })?;
        builder.with_client_cert_verifier(verifier)
    } else {
        builder.with_no_client_auth()
    };

    builder
        .with_single_cert(server_certs, server_key)
        .map_err(|err| PqcError::TlsConfigError {
            detail: format!("falha ao configurar certificado do servidor mTLS: {err}"),
        })
}

/// Valida *fail-closed* os parâmetros negociados após o handshake TLS/mTLS.
///
/// Rejeita qualquer versão diferente de TLS 1.3 e, em [`PqcTlsMode::HybridPqcStrict`],
/// rejeita qualquer grupo de troca de chaves diferente de [`NamedGroup::X25519MLKEM768`].
pub fn verify_negotiated_pqc_handshake(
    mode: PqcTlsMode,
    protocol_version: Option<ProtocolVersion>,
    kx_group: Option<NamedGroup>,
) -> Result<(), PqcError> {
    if protocol_version != Some(ProtocolVersion::TLSv1_3) {
        return Err(PqcError::TlsDowngradeRejected {
            expected: "TLSv1.3",
            detail: format!("versão TLS negociada não autorizada: {protocol_version:?}"),
        });
    }
    if matches!(mode, PqcTlsMode::HybridPqcStrict) && kx_group != Some(NamedGroup::X25519MLKEM768) {
        return Err(PqcError::TlsDowngradeRejected {
            expected: PQC_HYBRID_KEM_GROUP_NAME,
            detail: format!(
                "downgrade de KEM rejeitado em modo PQC estrito: grupo negociado {kx_group:?}"
            ),
        });
    }
    Ok(())
}
