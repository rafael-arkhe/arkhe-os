//! Contrato normativo *fail-closed* de isolamento econômico (`FC-07` / `ADV-SA-09` / `SA-I09`).
//!
//! Enforça a fronteira constitucional `ECON -.-> V4`:
//! - Todo payload econômico, de billing (`vuRjRlhmN9M`) ou DePIN opera exclusivamente sob a tag
//!   [`RESOURCE_PROVISIONING_ONLY`].
//! - Invariante estrita de peso de voto: `vote_weight == 0` ([`ECON_VOTE_WEIGHT_INVARIANT`]).
//! - Qualquer tentativa de carregar `vote_weight > 0`, omitir/adulterar a tag
//!   `RESOURCE_PROVISIONING_ONLY` ou influenciar `L7`, `L10 Quórum`, `ModelRegistry` ou votação de
//!   governança é rejeitada em modo *fail-closed* com [`ECON_ISOLATION_VIOLATION`] e peso efetivo
//!   `0`.

use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Tag normativa obrigatória de isolamento econômico (`ECON -.-> V4` / `SA-I09` / `FC-07`).
pub const RESOURCE_PROVISIONING_ONLY: &str = "RESOURCE_PROVISIONING_ONLY";

/// Código de erro canônico retornado em qualquer violação da fronteira econômica `FC-07`.
pub const ECON_ISOLATION_VIOLATION: &str = "ECON_ISOLATION_VIOLATION";

/// Invariante constitucional de peso de voto para payloads econômicos/billing/DePIN (`vote_weight == 0`).
pub const ECON_VOTE_WEIGHT_INVARIANT: u64 = 0;

/// Identificador canônico do contrato de isolamento econômico (`FC-07`).
pub const ECON_ISOLATION_CONTRACT_ID: &str = "FC-07";

/// Identificador da lacuna adversarial bloqueadora fechada por este contrato (`ADV-SA-09`).
pub const ECON_ISOLATION_ADVERSARIAL_ID: &str = "ADV-SA-09";

/// Identificador da invariante arquitetural do Standalone App AGI (`SA-I09`).
pub const ECON_ISOLATION_INVARIANT_ID: &str = "SA-I09";

/// Identificador canônico do loop de billing governado (`vuRjRlhmN9M`).
pub const ECON_BILLING_LOOP_ID: &str = "vuRjRlhmN9M";

/// Versão fechada do veredito de isolamento econômico (`FC-07`).
pub const SCHEMA_ECON_ISOLATION_VERDICT_V1: &str = "usf.contract.econ-isolation-verdict.v1";

/// Domínio de origem de um payload econômico na fronteira `ECON -.-> V4`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EconomicPayloadDomain {
    /// Faturamento governado (`vuRjRlhmN9M` / billing).
    Billing,
    /// Despacho ou provisionamento de recursos DePIN (`ARKHE-JOB-PROTOCOL-v0.1`).
    Depin,
    /// Telemetria ou orçamento econômico de provisionamento.
    EconomicTelemetry,
}

/// Superfície alvo declarada por um payload econômico.
///
/// Somente [`GovernanceTargetSurface::ResourceProvisioning`] é permitida para payloads `ECON`.
/// Qualquer tentativa de endereçar `L7`, `L10 Quórum`, `ModelRegistry` ou votação de governança
/// viola `FC-07` / `SA-I09`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GovernanceTargetSurface {
    /// Provisionamento puro de recursos sem influência em governança (`RESOURCE_PROVISIONING_ONLY`).
    ResourceProvisioning,
    /// Camada `L7` (Guardian AIs α/β/γ e monitoramento constitucional) — estritamente proibida para `ECON`.
    L7GuardianAis,
    /// Camada `L10 Quórum` (quórum constitucional / federação) — estritamente proibida para `ECON`.
    L10Quorum,
    /// `ModelRegistry` (`pin` / `promote` / `resolve`) — estritamente proibido para `ECON`.
    ModelRegistry,
    /// Qualquer votação de governança ou autoridade epistêmica `V4` — estritamente proibida para `ECON`.
    GovernanceVote,
}

/// Payload econômico/billing/DePIN submetido à fronteira *fail-closed* `FC-07`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicPayload {
    pub payload_id: String,
    pub source_loop_id: String,
    pub domain: EconomicPayloadDomain,
    pub isolation_tag: Option<String>,
    pub vote_weight: u64,
    pub target_surface: GovernanceTargetSurface,
    pub resource_units: u64,
}

/// Comprovante determinístico emitido quando um payload econômico satisfaz integralmente `FC-07`
/// (`RESOURCE_PROVISIONING_ONLY`, `vote_weight == 0` e `target_surface == ResourceProvisioning`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicIsolationReceipt {
    pub schema_version: String,
    pub contract_id: String,
    pub payload_id: String,
    pub source_loop_id: String,
    pub domain: EconomicPayloadDomain,
    pub isolation_tag: String,
    pub effective_vote_weight: u64,
    pub target_surface: GovernanceTargetSurface,
    pub allowed: bool,
}

/// Relatório determinístico *fail-closed* da avaliação `FC-07` para consumo por verificadores e UIs.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EconomicIsolationReport {
    pub schema_version: String,
    pub contract_id: String,
    pub payload_id: String,
    pub domain: EconomicPayloadDomain,
    pub isolation_tag: Option<String>,
    pub attempted_vote_weight: u64,
    pub effective_vote_weight: u64,
    pub target_surface: GovernanceTargetSurface,
    pub accepted: bool,
    pub error_code: Option<String>,
    pub detail: String,
}

/// Taxonomia fechada de erros de violação do isolamento econômico (`ECON_ISOLATION_VIOLATION`).
#[derive(Debug, Error, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "reason", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum EconIsolationError {
    #[error(
        "ECON_ISOLATION_VIOLATION: payload '{payload_id}' ({domain:?}) tentou carregar vote_weight={attempted_vote_weight} (invariante exige vote_weight == 0; effective_vote_weight={effective_vote_weight})"
    )]
    NonZeroVoteWeight {
        payload_id: String,
        domain: EconomicPayloadDomain,
        attempted_vote_weight: u64,
        effective_vote_weight: u64,
    },

    #[error(
        "ECON_ISOLATION_VIOLATION: payload '{payload_id}' ({domain:?}) sem tag obrigatória '{expected_tag}' (recebido={received_tag:?}; effective_vote_weight={effective_vote_weight})"
    )]
    MissingOrInvalidIsolationTag {
        payload_id: String,
        domain: EconomicPayloadDomain,
        received_tag: Option<String>,
        expected_tag: String,
        effective_vote_weight: u64,
    },

    #[error(
        "ECON_ISOLATION_VIOLATION: payload '{payload_id}' ({domain:?}) tentou influenciar superfície protegida {target_surface:?} (ECON -.-> V4 proibido; effective_vote_weight={effective_vote_weight})"
    )]
    ForbiddenGovernanceInfluence {
        payload_id: String,
        domain: EconomicPayloadDomain,
        target_surface: GovernanceTargetSurface,
        effective_vote_weight: u64,
    },

    #[error(
        "ECON_ISOLATION_VIOLATION: payload '{payload_id}' rejeitado fail-closed por metadados inválidos: {detail} (effective_vote_weight={effective_vote_weight})"
    )]
    InvalidPayloadMetadata {
        payload_id: String,
        detail: String,
        effective_vote_weight: u64,
    },
}

/// Contrato de fronteira *fail-closed* para isolamento econômico (`FC-07` / `ADV-SA-09` / `SA-I09`).
///
/// Garante que qualquer payload econômico, de billing (`vuRjRlhmN9M`) ou DePIN:
/// 1. Porte explicitamente a tag `RESOURCE_PROVISIONING_ONLY`;
/// 2. Respeite estritamente `vote_weight == 0`;
/// 3. Nunca influencie `L7`, `L10 Quórum`, `ModelRegistry` ou votação de governança;
/// 4. Retorne `ECON_ISOLATION_VIOLATION` e peso efetivo `0` diante de qualquer violação.
pub trait EconomicIsolationGate: Send + Sync {
    /// Valida um [`EconomicPayload`] em modo *fail-closed*, emitindo [`EconomicIsolationReceipt`]
    /// apenas quando todas as invariantes de `FC-07` são satisfeitas.
    fn enforce_economic_isolation(
        &self,
        payload: &EconomicPayload,
    ) -> Result<EconomicIsolationReceipt, EconIsolationError>;

    /// Avalia um [`EconomicPayload`] produzindo relatório estruturado com `effective_vote_weight == 0`.
    fn evaluate_economic_isolation(&self, payload: &EconomicPayload) -> EconomicIsolationReport;

    /// Retorna o peso de voto efetivo na fronteira `ECON -.-> V4` (invariante constitucional `0`).
    fn effective_vote_weight(&self, payload: &EconomicPayload) -> u64;
}
