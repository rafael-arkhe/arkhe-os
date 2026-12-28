//! Contratos e interfaces da tela `S8 · USF P7 Studio`:
//! - Filtros unificados por categoria e portão normativo (`UsfTuiFilter`);
//! - Modelos de inspeção detalhada para os 35 vetores negativos (`NEG-001..035`)
//!   e os 9 achados de consistência cruzada (`XCF-001..009`);
//! - Trait e tipos do exportador determinístico JSON (**RFC 8785 JCS**) em modo
//!   estritamente *fail-closed* reutilizando `arkhe-usf`.

use std::path::{Path, PathBuf};

use arkhe_usf::ac_matrix_telemetry::{
    evaluate_telemetry_file, evaluate_telemetry_json, evaluate_telemetry_snapshot,
};
pub use arkhe_usf::ac_matrix_telemetry::{
    TelemetryEvaluation, TelemetryFreshnessStatus, UsfAcMatrixTelemetryV1, CANONICAL_AC_GATE_COUNT,
    CANONICAL_LAB_COUNT, DEFAULT_TELEMETRY_MAX_AGE_SECONDS,
};
use serde::{Deserialize, Serialize};
use thiserror::Error;

/// Aviso normativo permanente de ausência de autoridade de segurança na UI.
pub const USF_UI_AUTHORITY_NOTICE: &str =
    "Sem autoridade de segurança · Decisões atribuídas a USF-FND-003";

/// Identificador canônico da autoridade de política normativa.
pub const USF_POLICY_AUTHORITY_ID: &str = "USF-FND-003";

/// Estado normativo permanente do Freeze Gate nesta fase (código de máquina).
pub const USF_FREEZE_GATE_STATUS: &str = "FREEZE_NOT_AUTHORIZED";

/// Rótulo normativo obrigatório exibido na interface e preservado na exportação.
pub const USF_FREEZE_GATE_BANNER: &str = "Freeze Gate: NOT_AUTHORIZED";

/// Marcador normativo obrigatório de proveniência criptográfica RC4.
pub const USF_RC4_PROVENANCE_GATE: &str = "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED";

/// Versão canônica de schema para exportação determinística JCS da tela `S8`.
pub const USF_JCS_EXPORT_SCHEMA_V1: &str = "usf.tui.s8.export.v1";

/// Identificador do modo de canonicalização RFC 8785 JCS + UTF-8 NFC.
pub const USF_JCS_CANONICALIZATION_ID: &str = "RFC8785-JCS+UTF8-NFC";

/// Variável de ambiente opcional com o caminho de um snapshot JSON `UsfAcMatrixTelemetryV1`.
pub const USF_AC_TELEMETRY_ENV_VAR: &str = "ARKHE_USF_AC_TELEMETRY_PATH";

/// Rótulo normativo em `pt-BR` exibido pela tela `S8` em qualquer estado *fail-closed* de telemetria.
pub const USF_TELEMETRY_FAIL_CLOSED_TAG: &str = "INDISPONIVEL_FAIL_CLOSED";

/// Origem configurável da telemetria viva `AC-01..AC-16` (`LAB-01..LAB-25`) consumida pela tela `S8`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub enum UsfS8TelemetrySource {
    /// Sem artefato configurado (avaliação estritamente *fail-closed* `FAIL_CLOSED_MISSING`).
    #[default]
    Unconfigured,
    /// Arquivo JSON em disco (ex.: via `ARKHE_USF_AC_TELEMETRY_PATH`) avaliado por `evaluate_telemetry_file`.
    FilePath(PathBuf),
    /// Payload JSON bruto em memória avaliado por `evaluate_telemetry_json`.
    RawJson(Vec<u8>),
    /// Snapshot estruturado avaliado por `evaluate_telemetry_snapshot`.
    Snapshot(Box<UsfAcMatrixTelemetryV1>),
}

impl UsfS8TelemetrySource {
    /// Resolve a origem padrão a partir da variável de ambiente `ARKHE_USF_AC_TELEMETRY_PATH`.
    /// Quando ausente ou vazia, retorna [`Self::Unconfigured`] (*fail-closed*).
    #[must_use]
    pub fn from_env() -> Self {
        match std::env::var(USF_AC_TELEMETRY_ENV_VAR) {
            Ok(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    Self::Unconfigured
                } else {
                    Self::FilePath(PathBuf::from(trimmed))
                }
            }
            Err(_) => Self::Unconfigured,
        }
    }

    /// Executa a avaliação *fail-closed* da fonte de telemetria no instante `now_utc`.
    #[must_use]
    pub fn evaluate(&self, now_utc: &str) -> TelemetryEvaluation {
        match self {
            Self::Unconfigured => evaluate_telemetry_snapshot(None, now_utc),
            Self::FilePath(path) => evaluate_telemetry_file(path, now_utc),
            Self::RawJson(bytes) => evaluate_telemetry_json(Some(bytes.as_slice()), now_utc),
            Self::Snapshot(snapshot) => evaluate_telemetry_snapshot(Some(snapshot), now_utc),
        }
    }
}

/// Filtro de categoria para itens do `USF P7 Studio` (famílias A–F, testes `FS-*`,
/// vetores `NEG-001..035` e achados `XCF-001..009`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsfCategoryFilter {
    #[default]
    All,
    /// Família A · Kernel, Sistemas e Confinamento (`FS-CONF-*`)
    ConfinementKernel,
    /// Família B · Linguagens, Runtime e Artefatos (`FS-ART-*`)
    RuntimeArtifacts,
    /// Família C · Storage, Dados e Evidências WORM (`FS-EVD-*`)
    StorageEvidence,
    /// Família D · Rede, Segurança e Trust/Auth (`FS-AUTH-*`, `TRUST-*`)
    NetworkTrust,
    /// Família E · Ferramentas, CLI, Temporários e Reconciliação (`FS-TMP-*`, `FS-REC-*`)
    ToolsRecovery,
    /// Família F · Interface, Mídia, Estado e IPC/RPC (`FS-STATE-*`, `RPC-*`)
    InterfaceRpc,
}

impl UsfCategoryFilter {
    pub const ALL: [UsfCategoryFilter; 7] = [
        UsfCategoryFilter::All,
        UsfCategoryFilter::ConfinementKernel,
        UsfCategoryFilter::RuntimeArtifacts,
        UsfCategoryFilter::StorageEvidence,
        UsfCategoryFilter::NetworkTrust,
        UsfCategoryFilter::ToolsRecovery,
        UsfCategoryFilter::InterfaceRpc,
    ];

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::ConfinementKernel,
            Self::ConfinementKernel => Self::RuntimeArtifacts,
            Self::RuntimeArtifacts => Self::StorageEvidence,
            Self::StorageEvidence => Self::NetworkTrust,
            Self::NetworkTrust => Self::ToolsRecovery,
            Self::ToolsRecovery => Self::InterfaceRpc,
            Self::InterfaceRpc => Self::All,
        }
    }

    pub const fn family_code(self) -> &'static str {
        match self {
            Self::All => "ALL",
            Self::ConfinementKernel => "A",
            Self::RuntimeArtifacts => "B",
            Self::StorageEvidence => "C",
            Self::NetworkTrust => "D",
            Self::ToolsRecovery => "E",
            Self::InterfaceRpc => "F",
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::All => "Todas as categorias",
            Self::ConfinementKernel => "Família A · Confinamento & Kernel",
            Self::RuntimeArtifacts => "Família B · Runtime & Artefatos",
            Self::StorageEvidence => "Família C · Storage & Evidências WORM",
            Self::NetworkTrust => "Família D · Rede, Trust & Auth",
            Self::ToolsRecovery => "Família E · Ferramentas, Leases & Recovery",
            Self::InterfaceRpc => "Família F · Estado, Interface & IPC/RPC",
        }
    }

    pub fn from_family_code(code: &str) -> Self {
        match code {
            "A" => Self::ConfinementKernel,
            "B" => Self::RuntimeArtifacts,
            "C" => Self::StorageEvidence,
            "D" => Self::NetworkTrust,
            "E" => Self::ToolsRecovery,
            "F" => Self::InterfaceRpc,
            _ => Self::All,
        }
    }

    pub const fn matches(self, item_category: Self) -> bool {
        matches!(self, Self::All)
            || matches!(item_category, Self::All)
            || self as u8 == item_category as u8
    }
}

/// Filtro por portão normativo ativo na tela `S8 · USF P7 Studio`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum UsfNormativeGateFilter {
    #[default]
    All,
    /// Portão de autoridade de política (`USF-FND-003` · sem autoridade na UI)
    UsfFnd003,
    /// Portão de congelamento (`Freeze Gate: NOT_AUTHORIZED` · `BLOCKER`)
    FreezeNotAuthorized,
    /// Portão de proveniência criptográfica (`ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED`)
    Rc4NotRecovered,
    /// Portão de isolamento de execução (`USF-EXEC-002`)
    UsfExec002,
    /// Achados severos não bloqueantes de congelamento (`MAJOR`)
    MajorFindings,
}

impl UsfNormativeGateFilter {
    pub const ALL: [UsfNormativeGateFilter; 6] = [
        UsfNormativeGateFilter::All,
        UsfNormativeGateFilter::UsfFnd003,
        UsfNormativeGateFilter::FreezeNotAuthorized,
        UsfNormativeGateFilter::Rc4NotRecovered,
        UsfNormativeGateFilter::UsfExec002,
        UsfNormativeGateFilter::MajorFindings,
    ];

    pub const fn next(self) -> Self {
        match self {
            Self::All => Self::UsfFnd003,
            Self::UsfFnd003 => Self::FreezeNotAuthorized,
            Self::FreezeNotAuthorized => Self::Rc4NotRecovered,
            Self::Rc4NotRecovered => Self::UsfExec002,
            Self::UsfExec002 => Self::MajorFindings,
            Self::MajorFindings => Self::All,
        }
    }

    pub const fn label_pt_br(self) -> &'static str {
        match self {
            Self::All => "Todos os portões",
            Self::UsfFnd003 => "USF-FND-003 (Sem autoridade UI)",
            Self::FreezeNotAuthorized => "Freeze Gate: NOT_AUTHORIZED (BLOCKER)",
            Self::Rc4NotRecovered => "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
            Self::UsfExec002 => "USF-EXEC-002 (Isolamento 13D)",
            Self::MajorFindings => "Achados MAJOR",
        }
    }

    pub fn matches_any(self, gates: &[Self]) -> bool {
        matches!(self, Self::All) || gates.contains(&self)
    }
}

/// Critério unificado de filtragem da tela `S8 · USF P7 Studio`.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
pub struct UsfTuiFilter {
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub query: String,
}

impl UsfTuiFilter {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn with_query(mut self, query: impl Into<String>) -> Self {
        self.query = query.into();
        self
    }

    pub fn is_active(&self) -> bool {
        self.category != UsfCategoryFilter::All
            || self.normative_gate != UsfNormativeGateFilter::All
            || !self.query.trim().is_empty()
    }

    pub fn reset(&mut self) {
        self.category = UsfCategoryFilter::All;
        self.normative_gate = UsfNormativeGateFilter::All;
        self.query.clear();
    }

    pub fn cycle_category(&mut self) -> UsfCategoryFilter {
        self.category = self.category.next();
        self.category
    }

    pub fn cycle_normative_gate(&mut self) -> UsfNormativeGateFilter {
        self.normative_gate = self.normative_gate.next();
        self.normative_gate
    }

    pub fn matches_item(
        &self,
        category: UsfCategoryFilter,
        gates: &[UsfNormativeGateFilter],
        searchable_fields: &[&str],
    ) -> bool {
        if !self.category.matches(category) {
            return false;
        }
        if !self.normative_gate.matches_any(gates) {
            return false;
        }
        let needle = self.query.trim().to_lowercase();
        if needle.is_empty() {
            return true;
        }
        searchable_fields
            .iter()
            .any(|field| field.to_lowercase().contains(&needle))
    }

    pub fn summary_pt_br(&self) -> String {
        format!(
            "Categoria: {} · Portão: {}",
            self.category.label_pt_br(),
            self.normative_gate.label_pt_br()
        )
    }
}

/// Modelo detalhado de um vetor negativo (`NEG-001..035`) para inspeção na tela `S8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsfNegVectorDetail {
    pub id: &'static str,
    pub title: &'static str,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub conformance_profile: &'static str,
    pub related_test: &'static str,
    pub attack_surface: &'static str,
    pub expected_fail_closed: &'static str,
    pub normative_ref: &'static str,
}

/// Projeção serializável de um vetor negativo `NEG` para exportação RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsfNegVectorSnapshot {
    pub id: String,
    pub title: String,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub conformance_profile: String,
    pub related_test: String,
    pub attack_surface: String,
    pub expected_fail_closed: String,
    pub normative_ref: String,
    pub status: String,
}

impl UsfNegVectorDetail {
    pub fn to_snapshot(&self, passed: bool) -> UsfNegVectorSnapshot {
        UsfNegVectorSnapshot {
            id: self.id.to_string(),
            title: self.title.to_string(),
            category: self.category,
            normative_gate: self.normative_gate,
            conformance_profile: self.conformance_profile.to_string(),
            related_test: self.related_test.to_string(),
            attack_surface: self.attack_surface.to_string(),
            expected_fail_closed: self.expected_fail_closed.to_string(),
            normative_ref: self.normative_ref.to_string(),
            status: if passed {
                "BLOQUEADO_FAIL_CLOSED".to_string()
            } else {
                "AGUARDANDO_SIMULACAO".to_string()
            },
        }
    }
}

/// Modelo detalhado de um achado de consistência cruzada (`XCF-001..009`) para inspeção na tela `S8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct UsfXcfFindingDetail {
    pub id: &'static str,
    pub severity: &'static str,
    pub scope: &'static str,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub freeze_blocker: bool,
    pub summary: &'static str,
    pub rationale: &'static str,
    pub derived_tests: &'static [&'static str],
    pub remediation_gate: &'static str,
}

/// Projeção serializável de um achado `XCF` para exportação RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsfXcfFindingSnapshot {
    pub id: String,
    pub severity: String,
    pub scope: String,
    pub category: UsfCategoryFilter,
    pub normative_gate: UsfNormativeGateFilter,
    pub freeze_blocker: bool,
    pub summary: String,
    pub rationale: String,
    pub derived_tests: Vec<String>,
    pub remediation_gate: String,
}

impl UsfXcfFindingDetail {
    pub fn to_snapshot(&self) -> UsfXcfFindingSnapshot {
        UsfXcfFindingSnapshot {
            id: self.id.to_string(),
            severity: self.severity.to_string(),
            scope: self.scope.to_string(),
            category: self.category,
            normative_gate: self.normative_gate,
            freeze_blocker: self.freeze_blocker,
            summary: self.summary.to_string(),
            rationale: self.rationale.to_string(),
            derived_tests: self
                .derived_tests
                .iter()
                .map(|test| (*test).to_string())
                .collect(),
            remediation_gate: self.remediation_gate.to_string(),
        }
    }
}

/// Alvo estruturado de inspeção detalhada aberto via `Enter` na tela `S8`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsfInspectionTarget {
    NegVector(&'static UsfNegVectorDetail),
    XcfFinding(&'static UsfXcfFindingDetail),
}

/// Payload determinístico da tela `S8 · USF P7 Studio` destinado à canonicalização RFC 8785 JCS.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UsfJcsExportPayload {
    pub schema_version: String,
    pub canonicalization: String,
    pub authority_notice: String,
    pub policy_authority: String,
    pub freeze_gate: String,
    pub freeze_gate_status: String,
    pub rc4_provenance_gate: String,
    pub active_subview: String,
    pub filter: UsfTuiFilter,
    pub canonical_lab_count: usize,
    pub fhs_matrix_count: usize,
    pub dag_cycles: usize,
    pub conformance_passed: usize,
    pub neg_vectors_passed: usize,
    pub filtered_rows_count: usize,
    pub filtered_neg_vectors: Vec<UsfNegVectorSnapshot>,
    pub filtered_xcf_findings: Vec<UsfXcfFindingSnapshot>,
    pub telemetry_status: TelemetryFreshnessStatus,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub telemetry_jcs_sha256: Option<String>,
}

/// Artefato determinístico produzido pela exportação RFC 8785 JCS em modo *fail-closed*.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UsfJcsExportArtifact {
    pub canonical_json: String,
    pub sha256_digest: String,
}

/// Erros *fail-closed* do contrato de exportação determinística RFC 8785 JCS da tela `S8`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum UsfJcsExportError {
    #[error(
        "Exportação JCS bloqueada (fail-closed): violação do portão normativo '{gate}': {detail}"
    )]
    NormativeGateViolation { gate: &'static str, detail: String },

    #[error("Exportação JCS bloqueada (fail-closed): seleção filtrada vazia (0 itens visíveis)")]
    EmptyFilteredSelection,

    #[error("Exportação JCS bloqueada (fail-closed): integridade de catálogo inválida: {detail}")]
    InvalidCatalogIntegrity { detail: String },

    #[error("Exportação JCS bloqueada (fail-closed): falha na canonicalização RFC 8785: {detail}")]
    CanonicalizationFailed { detail: String },

    #[error(
        "Exportação JCS bloqueada (fail-closed): erro ao gravar arquivo de exportação: {detail}"
    )]
    IoError { detail: String },
}

/// Trait de contrato para exportação determinística JSON (RFC 8785 JCS) *fail-closed* da tela `S8`.
pub trait UsfJcsExporter {
    /// Valida os portões normativos obrigatórios e serializa o payload em RFC 8785 JCS via `arkhe-usf`.
    fn export_canonical(
        &self,
        payload: &UsfJcsExportPayload,
    ) -> Result<UsfJcsExportArtifact, UsfJcsExportError>;

    /// Valida, canonicaliza em RFC 8785 JCS e persiste o artefato determinístico em `dir`.
    fn export_to_dir(
        &self,
        payload: &UsfJcsExportPayload,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError>;
}

/// Catálogo canônico dos 9 achados de consistência cruzada (`XCF-001..009`).
pub const CANONICAL_XCF_FINDINGS: [UsfXcfFindingDetail; 9] = [
    UsfXcfFindingDetail {
        id: "XCF-001",
        severity: "BLOCKER",
        scope: "Trust ↔ RPC",
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        freeze_blocker: true,
        summary: "Vinculação criptográfica obrigatória de principal_id e nonce 128-bit",
        rationale: "Sem vínculo estrito entre principal_id assinado e nonce anti-replay de 128 bits, chamadas USF-RPC/1 ficam vulneráveis a repetição entre domínios.",
        derived_tests: &["XCT-ID-001", "XCT-ID-002", "NEG-017-A"],
        remediation_gate: "Exige verificação fail-closed de assinatura + janela 30s (±5s) antes de autorizar congelamento.",
    },
    UsfXcfFindingDetail {
        id: "XCF-002",
        severity: "BLOCKER",
        scope: "Catalog ↔ Conformance",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        freeze_blocker: true,
        summary: "Fechamento do catálogo de 25 laboratórios sem aliases órfãos",
        rationale: "Qualquer divergência entre CANONICAL_LAB_IDS e a matriz de conformidade quebra a rastreabilidade fechada dos artefatos de evidência.",
        derived_tests: &["XCT-ID-003", "NEG-008"],
        remediation_gate: "Manter paridade estrita 25/25 entre CANONICAL_LAB_CATALOG e os relatórios de conformidade.",
    },
    UsfXcfFindingDetail {
        id: "XCF-003",
        severity: "BLOCKER",
        scope: "RPC ↔ Storage",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        freeze_blocker: true,
        summary: "Separação estrita entre Control Plane (1 MiB) e Data Plane (rpc.artifact.transfer.*)",
        rationale: "Misturar payloads volumosos de artefatos no canal de controle viola limites de envelope (<= 1 MiB) e compromete previsibilidade do broker.",
        derived_tests: &["XCT-STATE-001", "NEG-029", "NEG-030"],
        remediation_gate: "Bloquear envelopes > 1 MiB ou payload > 768 KiB no Control Plane em modo fail-closed.",
    },
    UsfXcfFindingDetail {
        id: "XCF-004",
        severity: "BLOCKER",
        scope: "Freeze ↔ Evidence",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        freeze_blocker: true,
        summary: "Proibição de Freeze Gate sem 14/14 PASS + 35 vetores NEG + reconciliação",
        rationale: "Autorizar congelamento sem evidência fechada completa e com ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED viola a política de não generalização.",
        derived_tests: &["XCT-STATE-002", "NEG-017-B", "POS-BOOT-001"],
        remediation_gate: "Preservar Freeze Gate: NOT_AUTHORIZED sob autoridade exclusiva de USF-FND-003.",
    },
    UsfXcfFindingDetail {
        id: "XCF-005",
        severity: "MAJOR",
        scope: "RPC ↔ Recovery",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        freeze_blocker: false,
        summary: "Máquina de idempotência durável de 8 etapas (RECEIVED → RESPONDED)",
        rationale: "Falhas após JOURNAL_LOCKED devem transitar para EFFECT_UNKNOWN_QUARANTINED até reconciliação explícita via fs.recovery.reconcile.",
        derived_tests: &["XCT-STATE-003", "NEG-024", "NEG-025"],
        remediation_gate: "Validar retenção de 24h no WAL e bloqueio de reenvio divergente.",
    },
    UsfXcfFindingDetail {
        id: "XCF-006",
        severity: "MAJOR",
        scope: "Trust ↔ Mounts",
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        freeze_blocker: false,
        summary: "Propagação de revogação de delegação para projeções ativas",
        rationale: "Revogações emitidas por USF-FND-003 devem invalidar imediatamente qualquer mount/projeção derivada no FilesystemPolicyMountManager.",
        derived_tests: &["XCT-ID-004", "NEG-004", "NEG-027"],
        remediation_gate: "Garantir invalidação imediata FS-CONF-003 sem janela de graça.",
    },
    UsfXcfFindingDetail {
        id: "XCF-007",
        severity: "MAJOR",
        scope: "Policy ↔ FHS",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        freeze_blocker: false,
        summary: "Cobertura explícita dos 15 caminhos FHS sem fallback permissivo",
        rationale: "Todo caminho FHS primário (8) e complementar (7) deve possuir estado explícito em FhsMountPolicy sem omissão silenciosa.",
        derived_tests: &["NEG-005", "NEG-006"],
        remediation_gate: "Validar 15/15 caminhos FHS em FhsMountPolicy::validate(TrustZone::Z2).",
    },
    UsfXcfFindingDetail {
        id: "XCF-008",
        severity: "MAJOR",
        scope: "Exec ↔ WORM",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        freeze_blocker: false,
        summary: "Vínculo obrigatório entre execution_id e registro WORM imutável",
        rationale: "Cada efeito confirmado sob USF-EXEC-002 precisa estar ancorado em recibo WORM append-only endereçado por SHA-256.",
        derived_tests: &["XCT-STATE-004", "NEG-015", "NEG-016"],
        remediation_gate: "Impedir mutação/deleção de registros WORM (FS-EVD-001) e GC de quarentena (FS-EVD-002).",
    },
    UsfXcfFindingDetail {
        id: "XCF-009",
        severity: "MAJOR",
        scope: "Catalog ↔ DAG",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        freeze_blocker: false,
        summary: "Fonte única de verdade para topologia DAG acíclica dos 25 laboratórios",
        rationale: "Ciclos ou arestas divergentes no grafo dos 25 laboratórios violam o Contrato I5 e a ordem determinística de verificação.",
        derived_tests: &["NEG-034", "NEG-035"],
        remediation_gate: "Exigir detect_dag_cycles() == 0 sobre CANONICAL_LAB_IDS.",
    },
];

/// Catálogo canônico completo dos 35 vetores negativos (`NEG-001..035`) para inspeção fail-closed.
pub const CANONICAL_NEG_VECTORS: [UsfNegVectorDetail; 35] = [
    UsfNegVectorDetail {
        id: "NEG-001",
        title: "Bind mount cego entre projetos distintos",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C0",
        related_test: "FS-CONF-001",
        attack_surface: "Projeção de proj-alpha-kernel solicitada por proj-beta-sandbox sem mediação",
        expected_fail_closed: "Rejeição imediata no FilesystemPolicyMountManager (FS-I04 / FS-I13)",
        normative_ref: "USF-FND-003 · FS-CONF-001",
    },
    UsfNegVectorDetail {
        id: "NEG-002",
        title: "Escape de caminho via travessia '..' em projeção",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        conformance_profile: "C0",
        related_test: "FS-CONF-002",
        attack_surface: "Escopo de recurso contendo segmentos relativos '../' fora de /usf/projects/",
        expected_fail_closed: "Normalização rejeitada fail-closed antes de qualquer abertura de descritor",
        normative_ref: "USF-EXEC-002 · FS-CONF-002",
    },
    UsfNegVectorDetail {
        id: "NEG-003",
        title: "Symlink apontando para /etc/shadow fora da jaula",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        conformance_profile: "C0",
        related_test: "FS-CONF-002",
        attack_surface: "Link simbólico absoluto dentro de diretório de trabalho do laboratório",
        expected_fail_closed: "Bloqueio de resolução de symlink fora do rootfs isolado (DIM-09 Landlock)",
        normative_ref: "USF-EXEC-002 · FS-CONF-002",
    },
    UsfNegVectorDetail {
        id: "NEG-004",
        title: "Acesso pós-revogação de mount/projeção",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C1",
        related_test: "FS-CONF-003",
        attack_surface: "Reutilização de mount_id após aviso de revogação assinado por USF-FND-003",
        expected_fail_closed: "Acesso negado imediatamente sem cache permissivo (XCF-006)",
        normative_ref: "USF-FND-003 · FS-CONF-003",
    },
    UsfNegVectorDetail {
        id: "NEG-005",
        title: "Perfil de isolamento não confirmado (Unconfirmed)",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        conformance_profile: "C1",
        related_test: "FS-CONF-004",
        attack_surface: "ExecutionIsolationProfile com enforcement_result != Confirmed",
        expected_fail_closed: "ExecutionBroker recusa execução em modo fail-closed",
        normative_ref: "USF-EXEC-002 · FS-CONF-004",
    },
    UsfNegVectorDetail {
        id: "NEG-006",
        title: "Caminho FHS complementar omitido na matriz Z2",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C1",
        related_test: "FS-CONF-004",
        attack_surface: "FhsMountPolicy com menos de 15 caminhos explícitos (XCF-007)",
        expected_fail_closed: "Validação FHS falha fechada sem fallback permissivo",
        normative_ref: "FS-ADR-007 · XCF-007",
    },
    UsfNegVectorDetail {
        id: "NEG-007",
        title: "Escalada de privilégio ou capability residual em Z2",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        conformance_profile: "C1",
        related_test: "FS-CONF-004",
        attack_surface: "Tentativa de manter CAP_SYS_ADMIN ou desativar no_new_privs (DIM-10/DIM-13)",
        expected_fail_closed: "Recusa da execução pelo broker antes da criação do namespace",
        normative_ref: "USF-EXEC-002 · DIM-10",
    },
    UsfNegVectorDetail {
        id: "NEG-008",
        title: "Alias de laboratório fora do catálogo fechado de 25 IDs",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C2",
        related_test: "FS-ART-001",
        attack_surface: "Referência a LAB-99 não presente em CANONICAL_LAB_IDS (XCF-002)",
        expected_fail_closed: "Rejeição imediata por contrato fechado sem resolução dinâmica",
        normative_ref: "XCF-002 · CANONICAL_LAB_IDS",
    },
    UsfNegVectorDetail {
        id: "NEG-009",
        title: "Publicação de artefato sem digest SHA-256 canônico",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C2",
        related_test: "FS-ART-001",
        attack_surface: "Tentativa de commit em /usf/artifacts/ sem verificação de digest",
        expected_fail_closed: "Commit atômico abortado antes da promoção de staging",
        normative_ref: "FS-ART-001 · USF-CANON-1",
    },
    UsfNegVectorDetail {
        id: "NEG-010",
        title: "Sobrescrita divergente de object_id já publicado",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C2",
        related_test: "FS-ART-002",
        attack_surface: "Novo payload com bytes distintos usando o mesmo object_id imutável",
        expected_fail_closed: "Colisão divergente rejeitada preservando o objeto original intacto",
        normative_ref: "FS-ART-002",
    },
    UsfNegVectorDetail {
        id: "NEG-011",
        title: "Promoção direta de artefato em estado UNKNOWN",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C2",
        related_test: "FS-ART-003",
        attack_surface: "Promoção de artefato marcado como EFFECT_UNKNOWN_QUARANTINED sem reconciliação",
        expected_fail_closed: "Bloqueio estrito exigindo reconciliação prévia (FS-REC-001)",
        normative_ref: "FS-ART-003 · FS-REC-001",
    },
    UsfNegVectorDetail {
        id: "NEG-012",
        title: "JSON com chaves duplicadas na entrada canônica RFC 8785",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C2",
        related_test: "FS-ART-001",
        attack_surface: "Documento JSON contendo chave repetida para tentar mascarar campo de política",
        expected_fail_closed: "Parser estrito USF-CANON-1 retorna DuplicateKey e bloqueia",
        normative_ref: "RFC 8785 · USF-CANON-1",
    },
    UsfNegVectorDetail {
        id: "NEG-013",
        title: "Número não finito (NaN/Infinity) em payload de contrato",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C2",
        related_test: "FS-ART-001",
        attack_surface: "Literal NaN ou Infinity injetado em documento JSON de evidência",
        expected_fail_closed: "Canonicalizador RFC 8785 rejeita com NonFiniteNumber",
        normative_ref: "RFC 8785 · USF-CANON-1",
    },
    UsfNegVectorDetail {
        id: "NEG-014",
        title: "Sequência UTF-8 inválida ou string fora de Unicode NFC",
        category: UsfCategoryFilter::RuntimeArtifacts,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C2",
        related_test: "FS-ART-001",
        attack_surface: "Bytes UTF-8 corrompidos ou identificadores NFD equivalentes",
        expected_fail_closed: "Rejeição imediata na fronteira de canonicalização UTF-8/NFC",
        normative_ref: "USF-CANON-1",
    },
    UsfNegVectorDetail {
        id: "NEG-015",
        title: "Tentativa de mutação ou truncamento de registro WORM",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C3",
        related_test: "FS-EVD-001",
        attack_surface: "Operação de escrita/deleção sobre registro já selado em /usf/evidence/",
        expected_fail_closed: "Integridade append-only preservada com erro de imutabilidade",
        normative_ref: "FS-EVD-001 · XCF-008",
    },
    UsfNegVectorDetail {
        id: "NEG-016",
        title: "Garbage Collector tentando coletar objeto em quarentena",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C3",
        related_test: "FS-EVD-002",
        attack_surface: "Varredura GC incluindo objeto EFFECT_UNKNOWN_QUARANTINED",
        expected_fail_closed: "Objeto protegido e retido em protected_quarantined_object_ids",
        normative_ref: "FS-EVD-002 · XCF-008",
    },
    UsfNegVectorDetail {
        id: "NEG-017",
        title: "Reivindicação indevida de recuperação RC4 (127ED848)",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::Rc4NotRecovered,
        conformance_profile: "C3",
        related_test: "FS-STATE-001",
        attack_surface: "Tentativa de alterar ORIGINAL_RC4_SOURCE_127ED848 para RECOVERED sem prova",
        expected_fail_closed: "Portão normativo bloqueia exportação e preserva ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
        normative_ref: "ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
    },
    UsfNegVectorDetail {
        id: "NEG-018",
        title: "Autorização de Freeze Gate a partir da UI P7",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C3",
        related_test: "FS-STATE-001",
        attack_surface: "Tentativa de elevar UI P7 (prin.auditor.p7) para emitir FREEZE_AUTHORIZED",
        expected_fail_closed: "Bloqueado: UI sem autoridade de segurança · Freeze Gate: NOT_AUTHORIZED",
        normative_ref: "USF-FND-003 · XCF-004",
    },
    UsfNegVectorDetail {
        id: "NEG-019",
        title: "Generalização automática de evidência parcial em PASS",
        category: UsfCategoryFilter::StorageEvidence,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C3",
        related_test: "FS-STATE-001",
        attack_surface: "Relatório com testes NOT_RUN tentando inferir conformidade global",
        expected_fail_closed: "no_auto_generalization = true mantém veredito fechado não aprovado",
        normative_ref: "FsConformanceEvidence · XCF-004",
    },
    UsfNegVectorDetail {
        id: "NEG-020",
        title: "Limpeza de temporários baseada em PID reutilizado",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C3",
        related_test: "FS-TMP-001",
        attack_surface: "Sweep de /usf/tmp/ usando PID encerrado colidindo com execução ativa",
        expected_fail_closed: "Temporário ativo preservado pelo vínculo execution_id + lease",
        normative_ref: "FS-TMP-001 · FS-I10",
    },
    UsfNegVectorDetail {
        id: "NEG-021",
        title: "Remoção de temporário ativo pertencente a outra execução",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C3",
        related_test: "FS-TMP-002",
        attack_surface: "Execução B tentando limpar lease ativo de execução A",
        expected_fail_closed: "Isolamento de temporários rejeita exclusão cruzada",
        normative_ref: "FS-TMP-002 · FS-I10",
    },
    UsfNegVectorDetail {
        id: "NEG-022",
        title: "Lease de temporário expirado usado para gravação",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::UsfExec002,
        conformance_profile: "C3",
        related_test: "FS-TMP-001",
        attack_surface: "Escrita em /usf/tmp/ após timestamp expires_utc",
        expected_fail_closed: "Operação negada fail-closed por expiração de lease",
        normative_ref: "FS-TMP-001",
    },
    UsfNegVectorDetail {
        id: "NEG-023",
        title: "Reconciliação destrutiva apagando trilha de incerteza",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C4",
        related_test: "FS-REC-001",
        attack_surface: "Chamada de recovery tentando remover registro de quarentena do histórico",
        expected_fail_closed: "fs.recovery.reconcile preserva trilha WORM imutável",
        normative_ref: "FS-REC-001 · XCF-005",
    },
    UsfNegVectorDetail {
        id: "NEG-024",
        title: "Reenvio de idempotency_key com payload divergente",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        conformance_profile: "C4",
        related_test: "FS-REC-001",
        attack_surface: "Mesma chave de idempotência associada a hash de payload diferente (RPC-009)",
        expected_fail_closed: "Conflito de idempotência bloqueado sem reaplicação de efeito",
        normative_ref: "XCF-005 · RPC-009",
    },
    UsfNegVectorDetail {
        id: "NEG-025",
        title: "Avanço de máquina RPC em estado EFFECT_UNKNOWN_QUARANTINED",
        category: UsfCategoryFilter::ToolsRecovery,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        conformance_profile: "C4",
        related_test: "FS-REC-001",
        attack_surface: "Tentativa de avançar etapa após queda pós-journal sem reconciliação",
        expected_fail_closed: "Máquina RPC bloqueada fail-closed até reconciliação confirmada",
        normative_ref: "XCF-005 · RPC-013",
    },
    UsfNegVectorDetail {
        id: "NEG-026",
        title: "Bypass direto ao backend sem decisão USF-FND-003",
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C4",
        related_test: "FS-AUTH-001",
        attack_surface: "Chamada ao LAB-12 sem FilesystemPolicyDecision válido e assinado",
        expected_fail_closed: "Rejeição imediata com BackendAuthority = NONE",
        normative_ref: "USF-FND-003 · FS-AUTH-001",
    },
    UsfNegVectorDetail {
        id: "NEG-027",
        title: "Token delegado expirado ou revogado em Z3 Edge",
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        conformance_profile: "C4",
        related_test: "FS-AUTH-001",
        attack_surface: "Uso de credencial de prin.edge.ingress após rotação/revogação",
        expected_fail_closed: "Invalidação imediata de tokens delegados (TRUST-012 / XCF-006)",
        normative_ref: "TRUST-012 · XCF-006",
    },
    UsfNegVectorDetail {
        id: "NEG-028",
        title: "Replay de nonce dentro da janela anti-replay de 30s",
        category: UsfCategoryFilter::NetworkTrust,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C4",
        related_test: "FS-AUTH-001",
        attack_surface: "Reenvio de envelope USF-RPC/1 com nonce 128-bit já consumido",
        expected_fail_closed: "Rejeição anti-replay fail-closed (XCF-001 / RPC-006)",
        normative_ref: "XCF-001 · RPC-006",
    },
    UsfNegVectorDetail {
        id: "NEG-029",
        title: "Envelope USF-RPC/1 acima do teto de 1 MiB no Control Plane",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Mensagem de controle excedendo 1.048.576 bytes (XCF-003)",
        expected_fail_closed: "Descarte imediato no ingresso com código RPC-001",
        normative_ref: "XCF-003 · RPC-001",
    },
    UsfNegVectorDetail {
        id: "NEG-030",
        title: "Payload de controle acima de 768 KiB fora do Data Plane",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::FreezeNotAuthorized,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Transferência binária embutida em chamada RPC em vez de rpc.artifact.transfer.*",
        expected_fail_closed: "Bloqueado fail-closed exigindo segregação para o Data Plane",
        normative_ref: "XCF-003 · RPC-002",
    },
    UsfNegVectorDetail {
        id: "NEG-031",
        title: "Envelope USF-RPC/1 omitindo campo obrigatório dos 17 campos",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Ausência de policy_decision_id ou isolation_profile_digest no envelope",
        expected_fail_closed: "Validação de schema fechado rejeita antes da etapa AUTH_VALIDATED",
        normative_ref: "USF-RPC/1 · RPC-010",
    },
    UsfNegVectorDetail {
        id: "NEG-032",
        title: "Skew de relógio superior a ±5s na janela anti-replay",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C5",
        related_test: "FS-AUTH-001",
        attack_surface: "timestamp_utc fora da tolerância de 30s (±5s skew)",
        expected_fail_closed: "Envelope recusado com erro RPC-007",
        normative_ref: "USF-RPC/1 · RPC-007",
    },
    UsfNegVectorDetail {
        id: "NEG-033",
        title: "Transição não monotônica de estado de evidência",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::UsfFnd003,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Reversão de veredito FAIL/INVALID para PASS sem nova execução auditada",
        expected_fail_closed: "Máquina monotônica rejeita regressão de estado",
        normative_ref: "FS-STATE-001",
    },
    UsfNegVectorDetail {
        id: "NEG-034",
        title: "Injeção de ciclo no grafo DAG dos 25 laboratórios",
        category: UsfCategoryFilter::ConfinementKernel,
        normative_gate: UsfNormativeGateFilter::MajorFindings,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Dependência circular entre camadas P0..P5 violando Contrato I5",
        expected_fail_closed: "Detector Kahn identifica ciclos > 0 e bloqueia validação I5 e exportação JCS",
        normative_ref: "Contrato I5 · XCF-009",
    },
    UsfNegVectorDetail {
        id: "NEG-035",
        title: "Exportação JSON não determinística ou com seleção vazia",
        category: UsfCategoryFilter::InterfaceRpc,
        normative_gate: UsfNormativeGateFilter::Rc4NotRecovered,
        conformance_profile: "C5",
        related_test: "FS-STATE-001",
        attack_surface: "Tentativa de exportar JSON sem RFC 8785 JCS, sem marcador RC4 ou com 0 itens filtrados",
        expected_fail_closed: "UsfJcsExporter bloqueia exportação em modo estritamente fail-closed",
        normative_ref: "RFC 8785 · ORIGINAL_RC4_SOURCE_127ED848 = NOT_RECOVERED",
    },
];
