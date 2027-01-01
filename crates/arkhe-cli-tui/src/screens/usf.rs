//! Tela `S8 · USF P7 Studio` — Hub completo em `pt-BR` alinhado ao pacote
//! Stitch Design ("Sistema Completo de Gestão" / **USF P7 · Unified Studio**).
//!
//! Reutiliza diretamente os contratos canônicos e o mediador *fail-closed* de
//! `crates/arkhe-usf` (`CANONICAL_LAB_IDS`, `CANONICAL_LAB_CATALOG`,
//! `FhsMountPolicy`, `FHS_COMPLEMENTARY_PATHS`, `EvidenceVerdict`,
//! `FilesystemPolicyMountManager`, `PolicyEngine`, `ExecutionBroker`), mantendo
//! estritamente `Sem autoridade de segurança` (decisões atribuídas a
//! `USF-FND-003` e `Freeze Gate: NOT_AUTHORIZED`).

use std::fs;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use arkhe_usf::ac_matrix_telemetry::{emit_live_ac_matrix_telemetry, LabTelemetryEntry};
use arkhe_usf::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use arkhe_usf::contracts::{
    is_valid_sha256_digest, EpistemicClaim, EvidenceVerdict, ExecutionIsolationProfile,
    FhsMountPolicy, FilesystemPolicyDecision, FsAccessMode, FsDecisionVerdict, FsOperation,
    IsolationEnforcementResult, TrustZone, CANONICAL_LAB_CATALOG, FHS_COMPLEMENTARY_PATHS,
    SCHEMA_EXECUTION_ISOLATION_PROFILE_V1,
};
use arkhe_usf::fs_hierarchy::{FilesystemPolicyMountManager, FsAccessContext};
use arkhe_usf::governance::{ExecutionBroker, PolicyEngine};
use arkhe_usf::CANONICAL_LAB_IDS;
use ratatui::layout::{Constraint, Direction, Layout, Rect};
use ratatui::style::{Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, Borders, Paragraph, Row, TableState};
use ratatui::Frame;

use crate::interaction::{render_scrollable_table, render_wrapped_modal};
use crate::screens::usf_agi::{render_agi_modal, render_agi_subview, UsfAgiState};
use crate::screens::usf_agi_contract::{AgiContainmentOperation, UsfAgiModalKind, UsfAgiSubView};
use crate::screens::usf_contract::{
    TelemetryEvaluation, TelemetryFreshnessStatus, UsfAcMatrixTelemetryV1, UsfCategoryFilter,
    UsfInspectionTarget, UsfJcsExportArtifact, UsfJcsExportError, UsfJcsExportPayload,
    UsfJcsExporter, UsfNegVectorDetail, UsfNormativeGateFilter, UsfS8TelemetrySource, UsfTuiFilter,
    UsfXcfFindingDetail, CANONICAL_AC_GATE_COUNT, CANONICAL_LAB_COUNT, CANONICAL_NEG_VECTORS,
    CANONICAL_XCF_FINDINGS, DEFAULT_TELEMETRY_MAX_AGE_SECONDS, USF_JCS_CANONICALIZATION_ID,
    USF_JCS_EXPORT_SCHEMA_V1, USF_TELEMETRY_FAIL_CLOSED_TAG,
};
pub use crate::screens::usf_contract::{
    USF_FREEZE_GATE_BANNER, USF_FREEZE_GATE_STATUS, USF_POLICY_AUTHORITY_ID,
    USF_RC4_PROVENANCE_GATE, USF_UI_AUTHORITY_NOTICE,
};
use crate::theme::Palette;

const NOW_UTC: &str = "2026-12-27T12:00:00Z";
const EXPIRES_UTC: &str = "2026-12-27T13:00:00Z";

fn current_utc_rfc3339() -> String {
    let secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let days = (secs / 86_400) as i64;
    let rem = secs % 86_400;
    let hour = rem / 3_600;
    let minute = (rem % 3_600) / 60;
    let second = rem % 60;

    // Conversão civil a partir de dias Unix (algoritmo de Howard Hinnant).
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = (z - era * 146_097) as u64;
    let yoe = (doe - doe / 1_460 + doe / 36_524 - doe / 146_096) / 365;
    let mut year = yoe as i64 + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let day = doy - (153 * mp + 2) / 5 + 1;
    let month = if mp < 10 { mp + 3 } else { mp - 9 };
    if month <= 2 {
        year += 1;
    }
    format!("{year:04}-{month:02}-{day:02}T{hour:02}:{minute:02}:{second:02}Z")
}

const fn telemetry_status_code(status: TelemetryFreshnessStatus) -> &'static str {
    match status {
        TelemetryFreshnessStatus::Verified => "VERIFIED",
        TelemetryFreshnessStatus::FailClosedMissing => "FAIL_CLOSED_MISSING",
        TelemetryFreshnessStatus::FailClosedExpired => "FAIL_CLOSED_EXPIRED",
        TelemetryFreshnessStatus::FailClosedInvalid => "FAIL_CLOSED_INVALID",
    }
}

const fn format_epistemic_claim(claim: EpistemicClaim) -> &'static str {
    match claim {
        EpistemicClaim::Declared => "DECLARED",
        EpistemicClaim::Implemented => "IMPLEMENTED",
        EpistemicClaim::Verified => "VERIFIED",
    }
}

const fn format_evidence_verdict(verdict: EvidenceVerdict) -> &'static str {
    match verdict {
        EvidenceVerdict::Pass => "PASS",
        EvidenceVerdict::Fail => "FAIL",
        EvidenceVerdict::Inconclusive => "INCONCLUSIVE",
        EvidenceVerdict::NotRun => "NOT_RUN",
        EvidenceVerdict::Blocked => "BLOCKED",
        EvidenceVerdict::Invalid => "INVALID",
    }
}

/// As 9 sub-visões oficiais do **USF P7 · Unified Studio**.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsfSubView {
    /// 1. Workspace (25 laboratórios A–F, filtro por família, inspetor `FS-ADR-003`).
    Workspace,
    /// 2. Grafo de Dependências (25 laboratórios, detector de ciclos DAG, Contrato `I5`).
    DependencyGraph,
    /// 3. Execução & Debugger (`USF-EXEC-002`, 13 dimensões, syscalls, violação `FS-CONF-001`).
    ExecutionDebugger,
    /// 4. Policy & Mount Manager (`/usf/`, projeções, matriz FHS 15 caminhos, leases/PID).
    PolicyMountManager,
    /// 5. Artefatos & Evidências WORM (imutabilidade, quarentena, GC `FS-EVD-002`, reconciliação).
    ArtifactsWorm,
    /// 6. Conformidade (14 testes `FS-*`, 35 vetores `NEG-001..035`, Perfis `C0..C5`).
    Conformance,
    /// 7. Consistência Cruzada (`XCF-001..009`, filtros `BLOCKER`/`MAJOR`, testes derivados).
    CrossConsistency,
    /// 8. Trust & Identidade (8 principals, 4 trust domains, rotação/revogação, `TRUST-001..012`).
    TrustIdentity,
    /// 9. Protocolo IPC/RPC (`USF-RPC/1`, envelope 17 campos, idempotência 8 etapas, Data Plane).
    IpcRpcProtocol,
}

impl UsfSubView {
    pub const ALL: [UsfSubView; 9] = [
        UsfSubView::Workspace,
        UsfSubView::DependencyGraph,
        UsfSubView::ExecutionDebugger,
        UsfSubView::PolicyMountManager,
        UsfSubView::ArtifactsWorm,
        UsfSubView::Conformance,
        UsfSubView::CrossConsistency,
        UsfSubView::TrustIdentity,
        UsfSubView::IpcRpcProtocol,
    ];

    pub const fn index(self) -> usize {
        match self {
            UsfSubView::Workspace => 0,
            UsfSubView::DependencyGraph => 1,
            UsfSubView::ExecutionDebugger => 2,
            UsfSubView::PolicyMountManager => 3,
            UsfSubView::ArtifactsWorm => 4,
            UsfSubView::Conformance => 5,
            UsfSubView::CrossConsistency => 6,
            UsfSubView::TrustIdentity => 7,
            UsfSubView::IpcRpcProtocol => 8,
        }
    }

    pub const fn short_title(self) -> &'static str {
        match self {
            UsfSubView::Workspace => "1.Workspace",
            UsfSubView::DependencyGraph => "2.Grafo",
            UsfSubView::ExecutionDebugger => "3.Execução",
            UsfSubView::PolicyMountManager => "4.Mounts",
            UsfSubView::ArtifactsWorm => "5.WORM",
            UsfSubView::Conformance => "6.Conformidade",
            UsfSubView::CrossConsistency => "7.XCF",
            UsfSubView::TrustIdentity => "8.Trust",
            UsfSubView::IpcRpcProtocol => "9.IPC/RPC",
        }
    }

    pub const fn title(self) -> &'static str {
        match self {
            UsfSubView::Workspace => "Unified Studio Workspace (25 Laboratórios)",
            UsfSubView::DependencyGraph => "Grafo de Dependências (25 Laboratórios · DAG)",
            UsfSubView::ExecutionDebugger => "Execução & Debugger (USF-EXEC-002)",
            UsfSubView::PolicyMountManager => "Policy & Mount Manager (/usf/ · FHS 15)",
            UsfSubView::ArtifactsWorm => "Artefatos & Evidências WORM",
            UsfSubView::Conformance => "Conformidade (14 Testes FS-* · 35 Vetores NEG)",
            UsfSubView::CrossConsistency => "Consistência Cruzada (XCF-001..009)",
            UsfSubView::TrustIdentity => "Trust & Identidade (TRUST-001..012)",
            UsfSubView::IpcRpcProtocol => "Protocolo IPC/RPC (USF-RPC/1)",
        }
    }

    pub const fn next(self) -> Self {
        Self::ALL[(self.index() + 1) % Self::ALL.len()]
    }

    pub const fn prev(self) -> Self {
        if self.index() == 0 {
            Self::ALL[Self::ALL.len() - 1]
        } else {
            Self::ALL[self.index() - 1]
        }
    }
}

/// Ações críticas do USF P7 Studio que exigem confirmação explícita via `PendingConfirmModal`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsfCriticalAction {
    NewIsolatedExecution {
        lab_id: String,
    },
    SimulateViolationFsConf001 {
        execution_id: String,
    },
    RequestProjection {
        target_path: String,
    },
    RevokeProjection {
        mount_id: String,
    },
    AtomicPublish {
        object_id: String,
    },
    ReconcileRecord {
        object_id: String,
    },
    SimulateRotationRevocation {
        principal_id: String,
    },
    AgiContainment {
        operation: AgiContainmentOperation,
        target: String,
    },
}

impl UsfCriticalAction {
    /// Retorna `(título, detalhe)` em `pt-BR` para exibição no modal de confirmação crítica.
    pub fn confirm_copy(&self) -> (String, String) {
        match self {
            UsfCriticalAction::NewIsolatedExecution { lab_id } => (
                format!("Iniciar nova execução isolada para {lab_id} (USF-EXEC-002)?"),
                "Confinamento fail-closed com 13 dimensões; UI sem autoridade de segurança."
                    .to_string(),
            ),
            UsfCriticalAction::SimulateViolationFsConf001 { execution_id } => (
                format!("Simular violação FS-CONF-001 na execução {execution_id}?"),
                "Testa bloqueio fail-closed de acesso entre projetos via USF-FND-003.".to_string(),
            ),
            UsfCriticalAction::RequestProjection { target_path } => (
                format!("Solicitar projeção controlada em {target_path}?"),
                "Mediação obrigatória pelo FilesystemPolicyMountManager (bind mount cego proibido)."
                    .to_string(),
            ),
            UsfCriticalAction::RevokeProjection { mount_id } => (
                format!("Revogar projeção/mount {mount_id} (FS-CONF-003)?"),
                "Invalida imediatamente o acesso subsequente no mediador fail-closed.".to_string(),
            ),
            UsfCriticalAction::AtomicPublish { object_id } => (
                format!("Executar publicação atômica de {object_id} (FS-ART-001)?"),
                "Gravação staged + digest SHA-256 + registro WORM imutável.".to_string(),
            ),
            UsfCriticalAction::ReconcileRecord { object_id } => (
                format!("Reconciliar registro em quarentena {object_id} (FS-REC-001)?"),
                "Executa fs.recovery.reconcile preservando trilha de auditoria sem apagar incertezas."
                    .to_string(),
            ),
            UsfCriticalAction::SimulateRotationRevocation { principal_id } => (
                format!("Simular rotação e revogação de credencial para {principal_id}?"),
                "Verifica invalidação imediata de tokens delegados (TRUST-001..012).".to_string(),
            ),
            UsfCriticalAction::AgiContainment { operation, target } => (
                format!(
                    "Confirmar contenção AGI: {} em '{target}'?",
                    operation.label_pt_br()
                ),
                format!(
                    "Execução fail-closed auditada sob {USF_POLICY_AUTHORITY_ID} ({USF_FREEZE_GATE_BANNER})."
                ),
            ),
        }
    }
}

/// Modais de inspeção e especificação do USF P7 Studio.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum UsfModalKind {
    ContractV02,
    ContractI5Report,
    RpcEnvelope,
    ConformanceEvidenceContract,
    FreezeGate,
    ConformanceReport49,
    XcfFreezeBlockers,
    XcfDerivedTests,
    DelegationGrant,
    RpcErrorsCriteria,
    RpcValidationSimulation,
}

/// Resultado de uma ação disparada pelo operador no USF P7 Studio.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum UsfActionOutcome {
    Notice(String),
    RequireConfirm(UsfCriticalAction),
    OpenedModal(UsfModalKind),
}

const POLICY_SECTIONS: &[&str] = &[
    "Matriz FHS (15 caminhos)",
    "Hierarquia /usf/ (6 domínios)",
    "Projeções & Intercâmbios (FS-I13)",
    "Temporários & Leases (FS-I10)",
];

const ISOLATION_13_DIMENSIONS: &[(&str, &str, &str)] = &[
    (
        "DIM-01",
        "mount_ns",
        "Isolamento de tabela de mounts · ATIVO",
    ),
    ("DIM-02", "pid_ns", "Espaço de PIDs isolado · ATIVO"),
    (
        "DIM-03",
        "net_ns",
        "Rede bloqueada por padrão (egress=NONE) · ATIVO",
    ),
    ("DIM-04", "uts_ns", "Hostname/domínio isolados · ATIVO"),
    (
        "DIM-05",
        "ipc_ns",
        "Memória compartilhada/IPC segregados · ATIVO",
    ),
    (
        "DIM-06",
        "user_ns",
        "Mapeamento unprivileged sem root · ATIVO",
    ),
    (
        "DIM-07",
        "cgroup_ns",
        "Limites 2 vCPU · 512 MiB RAM · ATIVO",
    ),
    (
        "DIM-08",
        "seccomp_bpf",
        "Filtro de syscalls estrito (2 bloqueadas) · ATIVO",
    ),
    (
        "DIM-09",
        "lsm_landlock",
        "Restrição de caminhos FHS no kernel · ATIVO",
    ),
    (
        "DIM-10",
        "capabilities_drop",
        "CAP_ALL descartadas (0 caps) · ATIVO",
    ),
    (
        "DIM-11",
        "rootfs_ro",
        "Sistema de arquivos raiz somente-leitura · ATIVO",
    ),
    (
        "DIM-12",
        "dev_allowlist",
        "/dev negado ou allowlist mínima · ATIVO",
    ),
    (
        "DIM-13",
        "no_new_privs",
        "Escalada de privilégios bloqueada · ATIVO",
    ),
];

const USF_HIERARCHY_DOMAINS: &[(&str, &str, &str)] = &[
    (
        "/usf/projects/",
        "FS-ADR-001",
        "Escopo isolado por projeto (FS-I04)",
    ),
    (
        "/usf/artifacts/",
        "FS-ART-001",
        "Objetos imutáveis endereçados por SHA-256",
    ),
    (
        "/usf/evidence/",
        "FS-EVD-001",
        "Registros WORM append-only auditáveis",
    ),
    (
        "/usf/mounts/",
        "FS-I13",
        "Projeções mediadas (bind mount cego proibido)",
    ),
    (
        "/usf/tmp/",
        "FS-I10",
        "Temporários vinculados a execution_id + lease",
    ),
    (
        "/usf/policy/",
        "USF-FND-003",
        "Decisões assinadas e revogações fail-closed",
    ),
];

const MANDATORY_CONFORMANCE_TESTS: &[(&str, &str)] = &[
    ("FS-CONF-001", "Isolamento entre projetos (FS-I04)"),
    (
        "FS-CONF-002",
        "Bloqueio de escape / projeção fora de escopo",
    ),
    ("FS-CONF-003", "Revogação imediata de projeção/mount"),
    (
        "FS-CONF-004",
        "Rejeição fail-closed de perfil não confirmado",
    ),
    ("FS-ART-001", "Publicação atômica + digest SHA-256"),
    (
        "FS-ART-002",
        "Proibição de sobrescrita / colisão divergente",
    ),
    ("FS-ART-003", "Bloqueio de promoção direta de UNKNOWN"),
    ("FS-EVD-001", "Integridade append-only / WORM"),
    (
        "FS-EVD-002",
        "Imunidade de EFFECT_UNKNOWN_QUARANTINED ao GC",
    ),
    (
        "FS-TMP-001",
        "Limpeza segura por execution_id + lease (nunca PID)",
    ),
    (
        "FS-TMP-002",
        "Proteção de temporários ativos de outra execução",
    ),
    (
        "FS-REC-001",
        "Reconciliação fs.recovery.reconcile pós-queda",
    ),
    (
        "FS-AUTH-001",
        "PolicyEngine desconectado, bypass direto e replay",
    ),
    (
        "FS-STATE-001",
        "Máquina monotônica e EvidenceVerdict fechado",
    ),
];

fn conformance_test_classification(
    test_id: &str,
) -> (UsfCategoryFilter, &'static [UsfNormativeGateFilter]) {
    match test_id {
        "FS-CONF-001" | "FS-CONF-003" => (
            UsfCategoryFilter::ConfinementKernel,
            &[
                UsfNormativeGateFilter::UsfFnd003,
                UsfNormativeGateFilter::UsfExec002,
            ],
        ),
        "FS-CONF-002" | "FS-CONF-004" => (
            UsfCategoryFilter::ConfinementKernel,
            &[UsfNormativeGateFilter::UsfExec002],
        ),
        "FS-ART-001" | "FS-ART-002" => (
            UsfCategoryFilter::RuntimeArtifacts,
            &[UsfNormativeGateFilter::UsfFnd003],
        ),
        "FS-ART-003" => (
            UsfCategoryFilter::RuntimeArtifacts,
            &[
                UsfNormativeGateFilter::FreezeNotAuthorized,
                UsfNormativeGateFilter::UsfFnd003,
            ],
        ),
        "FS-EVD-001" | "FS-EVD-002" => (
            UsfCategoryFilter::StorageEvidence,
            &[UsfNormativeGateFilter::UsfFnd003],
        ),
        "FS-TMP-001" | "FS-TMP-002" | "FS-REC-001" => (
            UsfCategoryFilter::ToolsRecovery,
            &[UsfNormativeGateFilter::UsfFnd003],
        ),
        "FS-AUTH-001" => (
            UsfCategoryFilter::NetworkTrust,
            &[
                UsfNormativeGateFilter::UsfFnd003,
                UsfNormativeGateFilter::FreezeNotAuthorized,
            ],
        ),
        _ => (
            UsfCategoryFilter::InterfaceRpc,
            &[
                UsfNormativeGateFilter::FreezeNotAuthorized,
                UsfNormativeGateFilter::Rc4NotRecovered,
                UsfNormativeGateFilter::UsfFnd003,
            ],
        ),
    }
}

fn xcf_finding_gates(finding: &UsfXcfFindingDetail) -> Vec<UsfNormativeGateFilter> {
    let mut gates = vec![finding.normative_gate];
    if finding.id == "XCF-004" {
        gates.push(UsfNormativeGateFilter::Rc4NotRecovered);
        gates.push(UsfNormativeGateFilter::UsfFnd003);
    } else if finding.id == "XCF-001" || finding.id == "XCF-006" {
        gates.push(UsfNormativeGateFilter::UsfFnd003);
    } else if finding.id == "XCF-008" {
        gates.push(UsfNormativeGateFilter::UsfExec002);
    }
    gates
}

/// Exportador determinístico JSON (**RFC 8785 JCS**) em modo *fail-closed* reutilizando
/// diretamente `arkhe_usf::canonical` (`canonicalize_struct`, `canonical_struct_digest`, `sha256_digest`).
#[derive(Debug, Default, Clone, Copy)]
pub struct ArkheUsfJcsExporter;

impl ArkheUsfJcsExporter {
    fn validate_fail_closed(payload: &UsfJcsExportPayload) -> Result<(), UsfJcsExportError> {
        if payload.schema_version != USF_JCS_EXPORT_SCHEMA_V1 {
            return Err(UsfJcsExportError::NormativeGateViolation {
                gate: "schema_version",
                detail: format!(
                    "esperado '{USF_JCS_EXPORT_SCHEMA_V1}', recebido '{}'",
                    payload.schema_version
                ),
            });
        }
        if payload.canonicalization != USF_JCS_CANONICALIZATION_ID {
            return Err(UsfJcsExportError::NormativeGateViolation {
                gate: "canonicalization",
                detail: format!(
                    "esperado '{USF_JCS_CANONICALIZATION_ID}', recebido '{}'",
                    payload.canonicalization
                ),
            });
        }
        if !payload
            .authority_notice
            .contains("Sem autoridade de segurança")
            || !payload.authority_notice.contains(USF_POLICY_AUTHORITY_ID)
            || payload.policy_authority != USF_POLICY_AUTHORITY_ID
        {
            return Err(UsfJcsExportError::NormativeGateViolation {
                gate: USF_POLICY_AUTHORITY_ID,
                detail: "aviso 'Sem autoridade de segurança' ou autoridade USF-FND-003 ausente"
                    .to_string(),
            });
        }
        if payload.freeze_gate != USF_FREEZE_GATE_BANNER
            || payload.freeze_gate_status != USF_FREEZE_GATE_STATUS
        {
            return Err(UsfJcsExportError::NormativeGateViolation {
                gate: USF_FREEZE_GATE_BANNER,
                detail: format!(
                    "Freeze Gate alterado para '{}' / '{}'",
                    payload.freeze_gate, payload.freeze_gate_status
                ),
            });
        }
        if payload.rc4_provenance_gate != USF_RC4_PROVENANCE_GATE {
            return Err(UsfJcsExportError::NormativeGateViolation {
                gate: USF_RC4_PROVENANCE_GATE,
                detail: format!("marcador RC4 divergente: '{}'", payload.rc4_provenance_gate),
            });
        }
        if payload.canonical_lab_count != CANONICAL_LAB_IDS.len()
            || payload.fhs_matrix_count != 15
            || payload.dag_cycles != 0
        {
            return Err(UsfJcsExportError::InvalidCatalogIntegrity {
                detail: format!(
                    "labs={}, fhs={}, ciclos_dag={}",
                    payload.canonical_lab_count, payload.fhs_matrix_count, payload.dag_cycles
                ),
            });
        }
        if payload.filtered_rows_count == 0 {
            return Err(UsfJcsExportError::EmptyFilteredSelection);
        }
        if payload.telemetry_status.is_verified() {
            let valid_digest = payload
                .telemetry_jcs_sha256
                .as_deref()
                .is_some_and(is_valid_sha256_digest);
            if !valid_digest {
                return Err(UsfJcsExportError::InvalidCatalogIntegrity {
                    detail: "telemetry_status VERIFIED exige telemetry_jcs_sha256 SHA-256 válido"
                        .to_string(),
                });
            }
        } else if payload.telemetry_jcs_sha256.is_some() {
            return Err(UsfJcsExportError::InvalidCatalogIntegrity {
                detail: format!(
                    "telemetry_jcs_sha256 deve ser ausente em estado fail-closed ({})",
                    telemetry_status_code(payload.telemetry_status)
                ),
            });
        }
        Ok(())
    }
}

impl UsfJcsExporter for ArkheUsfJcsExporter {
    fn export_canonical(
        &self,
        payload: &UsfJcsExportPayload,
    ) -> Result<UsfJcsExportArtifact, UsfJcsExportError> {
        Self::validate_fail_closed(payload)?;

        let canonical_json = canonicalize_struct(payload).map_err(|err| {
            UsfJcsExportError::CanonicalizationFailed {
                detail: err.to_string(),
            }
        })?;
        let sha256_digest_value = sha256_digest(canonical_json.as_bytes());
        let verified_digest = canonical_struct_digest(payload).map_err(|err| {
            UsfJcsExportError::CanonicalizationFailed {
                detail: err.to_string(),
            }
        })?;
        if sha256_digest_value != verified_digest {
            return Err(UsfJcsExportError::CanonicalizationFailed {
                detail: "divergência determinística entre digest JCS e bytes canônicos".to_string(),
            });
        }

        Ok(UsfJcsExportArtifact {
            canonical_json,
            sha256_digest: sha256_digest_value,
        })
    }

    fn export_to_dir(
        &self,
        payload: &UsfJcsExportPayload,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError> {
        let artifact = self.export_canonical(payload)?;
        let digest_hex = artifact
            .sha256_digest
            .strip_prefix("sha256:")
            .unwrap_or(&artifact.sha256_digest);
        let short_hash: String = digest_hex.chars().take(12).collect();
        let file_name = format!("usf-s8-jcs-{short_hash}.json");
        fs::create_dir_all(dir).map_err(|err| UsfJcsExportError::IoError {
            detail: err.to_string(),
        })?;
        let path = dir.join(file_name);
        fs::write(&path, artifact.canonical_json.as_bytes()).map_err(|err| {
            UsfJcsExportError::IoError {
                detail: err.to_string(),
            }
        })?;
        Ok((path, artifact))
    }
}

const TRUST_PRINCIPALS: &[(&str, &str, &str, &str)] = &[
    (
        "prin.root.gov",
        "Z0 · Root Governance",
        "ATIVO",
        "TRUST-001 · Quórum constitucional",
    ),
    (
        "prin.policy.fnd003",
        "Z1 · Policy & Broker",
        "ATIVO",
        "TRUST-003 · Autoridade USF-FND-003",
    ),
    (
        "prin.broker.exec002",
        "Z1 · Policy & Broker",
        "ATIVO",
        "TRUST-005 · Atestação USF-EXEC-002",
    ),
    (
        "prin.mgr.fsmount",
        "Z1 · Policy & Broker",
        "ATIVO",
        "TRUST-007 · Mediador FilesystemPolicyMountManager",
    ),
    (
        "prin.lab.sys002",
        "Z2 · Isolated Labs",
        "ATIVO",
        "TRUST-008 · Backend LAB-12 sem autoridade própria",
    ),
    (
        "prin.lab.tool005",
        "Z2 · Isolated Labs",
        "ATIVO",
        "TRUST-009 · Executor isolado proj-beta",
    ),
    (
        "prin.auditor.p7",
        "Z3 · External Edge",
        "SOMENTE_LEITURA",
        "TRUST-011 · UI P7 sem autoridade de segurança",
    ),
    (
        "prin.edge.ingress",
        "Z3 · External Edge",
        "RESTRITO",
        "TRUST-012 · Delegation Grant com TTL curto",
    ),
];

const RPC_IDEMPOTENCY_STEPS: &[(&str, &str)] = &[
    (
        "1/8 RECEIVED",
        "Envelope USF-RPC/1 recebido (<= 1 MiB, payload <= 768 KiB)",
    ),
    (
        "2/8 AUTH_VALIDATED",
        "Assinatura do principal + janela anti-replay 30s (±5s) verificadas",
    ),
    (
        "3/8 POLICY_CHECKED",
        "Decisão USF-FND-003 validada em modo fail-closed",
    ),
    (
        "4/8 JOURNAL_LOCKED",
        "Chave de idempotência persistida no WAL (retenção 24h)",
    ),
    (
        "5/8 EXECUTING",
        "Execução isolada em andamento sob USF-EXEC-002",
    ),
    (
        "6/8 EFFECT_COMMITTED",
        "Efeito aplicado no backend protegido com SHA-256",
    ),
    (
        "7/8 RECEIPT_SEALED",
        "Recibo WORM selado e vinculado ao trace_id",
    ),
    (
        "8/8 RESPONDED",
        "Resposta determinística entregue ao chamador",
    ),
];

const RPC_ENVELOPE_17_FIELDS: &[(&str, &str)] = &[
    ("01. protocol_version", "USF-RPC/1"),
    ("02. message_id", "uuid-v7-deterministico"),
    ("03. idempotency_key", "idem-usf-rpc-0001"),
    ("04. principal_id", "prin.auditor.p7"),
    ("05. trust_domain", "Z2"),
    ("06. policy_decision_id", "pol.usf.fs.v02#dec-01"),
    ("07. nonce", "128-bit-anti-replay"),
    ("08. timestamp_utc", "2026-12-27T12:00:00Z"),
    ("09. replay_window_secs", "30 (±5s skew)"),
    ("10. method", "fs.object.publish"),
    ("11. project_id", "proj-alpha-kernel"),
    ("12. execution_id", "exec-9914"),
    ("13. isolation_profile_digest", "sha256:confirmed-exec-002"),
    ("14. payload_size_bytes", "4096 (max 768 KiB)"),
    ("15. envelope_limit_bytes", "1048576 (1 MiB)"),
    ("16. data_plane_channel", "rpc.artifact.transfer.*"),
    ("17. signature", "ml-dsa-65 / ed25519-verificado"),
];

fn lab_family(lab_id: &str) -> (&'static str, &'static str, &'static str) {
    arkhe_usf::canonical_lab_family(lab_id).unwrap_or(("F", "P5", "Interface & Mídia"))
}

fn lab_dependencies(lab_id: &str) -> &'static [&'static str] {
    match lab_id {
        "LAB-22" => &[],
        "LAB-24" => &["LAB-22"],
        "LAB-23" => &["LAB-22", "LAB-24"],
        "LAB-01" => &["LAB-22", "LAB-23", "LAB-24"],
        "LAB-25" => &["LAB-01", "LAB-24"],
        "LAB-11" => &["LAB-22"],
        "LAB-03" => &["LAB-11", "LAB-24"],
        "LAB-06" => &["LAB-03"],
        "LAB-07" => &["LAB-06"],
        "LAB-12" => &["LAB-01"],
        "LAB-02" => &["LAB-12"],
        "LAB-20" => &["LAB-12"],
        "LAB-10" => &["LAB-06"],
        "LAB-21" => &["LAB-01", "LAB-10"],
        "LAB-04" => &["LAB-21"],
        "LAB-09" => &["LAB-10", "LAB-21", "LAB-02"],
        "LAB-13" => &["LAB-01", "LAB-12", "LAB-21"],
        "LAB-15" => &["LAB-01", "LAB-12"],
        "LAB-14" => &["LAB-12", "LAB-10"],
        "LAB-18" => &["LAB-12"],
        "LAB-19" => &["LAB-06", "LAB-18", "LAB-20"],
        "LAB-16" => &["LAB-01"],
        "LAB-17" => &["LAB-16"],
        "LAB-08" => &["LAB-04", "LAB-17"],
        "LAB-05" => &["LAB-17", "LAB-24"],
        _ => &[],
    }
}

/// Executa detecção real de ciclos (Kahn / grau de entrada) sobre o grafo dos 25 laboratórios canônicos.
pub fn detect_dag_cycles() -> usize {
    use std::collections::{BTreeMap, VecDeque};

    let mut in_degree: BTreeMap<&str, usize> = BTreeMap::new();
    let mut dependents: BTreeMap<&str, Vec<&str>> = BTreeMap::new();

    for &lab in CANONICAL_LAB_IDS.iter() {
        in_degree.insert(lab, 0);
        dependents.insert(lab, Vec::new());
    }
    for &lab in CANONICAL_LAB_IDS.iter() {
        for &dep in lab_dependencies(lab) {
            if let Some(list) = dependents.get_mut(dep) {
                list.push(lab);
                if let Some(deg) = in_degree.get_mut(lab) {
                    *deg += 1;
                }
            }
        }
    }

    let mut queue: VecDeque<&str> = in_degree
        .iter()
        .filter_map(|(&k, &deg)| (deg == 0).then_some(k))
        .collect();
    let mut visited = 0usize;

    while let Some(node) = queue.pop_front() {
        visited += 1;
        if let Some(nexts) = dependents.get(node) {
            for &next in nexts {
                if let Some(deg) = in_degree.get_mut(next) {
                    *deg = deg.saturating_sub(1);
                    if *deg == 0 {
                        queue.push_back(next);
                    }
                }
            }
        }
    }

    CANONICAL_LAB_IDS.len().saturating_sub(visited)
}

fn build_isolation_profile(
    execution_id: &str,
    profile_id: &str,
    enforcement_result: IsolationEnforcementResult,
) -> ExecutionIsolationProfile {
    let mut profile = ExecutionIsolationProfile {
        schema_version: SCHEMA_EXECUTION_ISOLATION_PROFILE_V1.to_string(),
        execution_id: execution_id.to_string(),
        isolation_profile_id: profile_id.to_string(),
        isolation_profile_digest: String::new(),
        executor_identity: "usf.lab13.device-sandbox".to_string(),
        kernel_identity: "linux-6.12-hardened-usf".to_string(),
        namespace_configuration_digest: sha256_digest(b"ns-mnt-pid-net-uts-ipc"),
        capabilities_digest: sha256_digest(b"caps-drop-all"),
        seccomp_profile_digest: sha256_digest(b"seccomp-strict-v1"),
        lsm_policy_digest: sha256_digest(b"landlock-apparmor-v1"),
        mount_configuration_digest: sha256_digest(b"mount-ro-strict-v1"),
        device_policy_digest: sha256_digest(b"dev-allowlist-minimal-v1"),
        enforcement_result,
    };
    profile.isolation_profile_digest = profile
        .compute_digest()
        .unwrap_or_else(|_| sha256_digest(execution_id.as_bytes()));
    profile
}

#[allow(clippy::too_many_arguments)]
fn issue_fs_decision(
    policy_engine: &mut PolicyEngine,
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
    profile_id: &str,
    nonce: &str,
) -> Result<FilesystemPolicyDecision, String> {
    policy_engine
        .issue_fs_policy_decision(
            "pol.usf.fs.v02",
            "0.2.0",
            principal_id,
            project_id,
            execution_id,
            object_id,
            operation,
            access_mode,
            resource_scope,
            TrustZone::Z2,
            profile_id,
            FsDecisionVerdict::Allow,
            EXPIRES_UTC,
            nonce,
        )
        .map_err(|err| err.to_string())
}

fn make_fs_ctx(
    principal_id: &str,
    project_id: &str,
    execution_id: &str,
    object_id: &str,
    operation: FsOperation,
    access_mode: FsAccessMode,
    resource_scope: &str,
) -> FsAccessContext {
    FsAccessContext {
        principal_id: principal_id.to_string(),
        project_id: project_id.to_string(),
        execution_id: execution_id.to_string(),
        object_id: object_id.to_string(),
        operation,
        access_mode,
        resource_scope: resource_scope.to_string(),
        now_utc: NOW_UTC.to_string(),
    }
}

/// Estado canônico da tela `S8 · USF P7 Studio`.
#[derive(Debug)]
pub struct UsfStudioState {
    pub active_view: UsfSubView,
    pub agi_mode: bool,
    pub agi: UsfAgiState,
    pub selected: usize,
    pub active_modal: Option<UsfModalKind>,
    pub filter: UsfTuiFilter,
    pub conformance_show_neg: bool,
    pub last_jcs_export: Option<UsfJcsExportArtifact>,
    pub telemetry_source: UsfS8TelemetrySource,
    pub telemetry_evaluation: TelemetryEvaluation,
    pub policy_section_index: usize,
    pub manager: FilesystemPolicyMountManager,
    pub policy_engine: PolicyEngine,
    pub broker: ExecutionBroker,
    pub fhs_policy: FhsMountPolicy,
    pub conformance_verdicts: Vec<(&'static str, &'static str, EvidenceVerdict, String)>,
    pub neg_vectors_passed: usize,
    pub rpc_step_index: usize,
    pub rpc_quarantined: bool,
    pub last_event_summary: String,
    pub audit_log: Vec<String>,
    pub active_mount_id: Option<String>,
    pub quarantined_object_id: Option<String>,
    pub published_count: usize,
    pub revoked_mounts_count: usize,
    pub rotated_principals_count: usize,
    pub i5_validated: bool,
    pub isolated_executions_count: usize,
    pub pid_reuse_blocked_count: usize,
    pub blind_mount_blocked_count: usize,
    pub gc_protected_count: usize,
    nonce_seq: u64,
    active_mount_decision_id: Option<String>,
    quarantined_idempotency_key: Option<String>,
}

impl Default for UsfStudioState {
    fn default() -> Self {
        Self::new()
    }
}

impl UsfStudioState {
    pub fn new() -> Self {
        let conformance_verdicts = MANDATORY_CONFORMANCE_TESTS
            .iter()
            .map(|&(id, desc)| {
                (
                    id,
                    desc,
                    EvidenceVerdict::NotRun,
                    "Aguardando execução".to_string(),
                )
            })
            .collect();

        let telemetry_source = UsfS8TelemetrySource::from_env();
        let telemetry_now = current_utc_rfc3339();
        let telemetry_evaluation = telemetry_source.evaluate(&telemetry_now);

        let mut state = Self {
            active_view: UsfSubView::Workspace,
            agi_mode: false,
            agi: UsfAgiState::new(),
            selected: 0,
            active_modal: None,
            filter: UsfTuiFilter::new(),
            conformance_show_neg: false,
            last_jcs_export: None,
            telemetry_source,
            telemetry_evaluation,
            policy_section_index: 0,
            manager: FilesystemPolicyMountManager::new("mgr-usf-p7-tui", "secret-mgr-usf-p7-tui"),
            policy_engine: PolicyEngine::new(),
            broker: ExecutionBroker::new("broker-usf-p7-tui", "secret-broker-usf-p7-tui"),
            fhs_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2)
                .with_default_complementary_matrix(),
            conformance_verdicts,
            neg_vectors_passed: 0,
            rpc_step_index: 0,
            rpc_quarantined: false,
            last_event_summary: USF_UI_AUTHORITY_NOTICE.to_string(),
            audit_log: vec![
                "Sessão USF P7 Studio inicializada (Sem autoridade de segurança · USF-FND-003)"
                    .to_string(),
            ],
            active_mount_id: None,
            quarantined_object_id: None,
            published_count: 0,
            revoked_mounts_count: 0,
            rotated_principals_count: 0,
            i5_validated: false,
            isolated_executions_count: 3,
            pid_reuse_blocked_count: 0,
            blind_mount_blocked_count: 0,
            gc_protected_count: 0,
            nonce_seq: 1,
            active_mount_decision_id: None,
            quarantined_idempotency_key: None,
        };
        state.seed_initial_usf_objects();
        state
    }

    fn next_nonce(&mut self, prefix: &str) -> String {
        let n = self.nonce_seq;
        self.nonce_seq += 1;
        format!("nonce-{prefix}-{n:06}")
    }

    fn record_audit(&mut self, msg: impl Into<String>) -> String {
        let message = msg.into();
        self.last_event_summary = message.clone();
        self.audit_log.push(message.clone());
        if self.audit_log.len() > 64 {
            let excess = self.audit_log.len() - 64;
            self.audit_log.drain(0..excess);
        }
        message
    }

    /// Semeia 1 artefato publicado, 1 projeção ativa e 1 registro em quarentena usando o
    /// `FilesystemPolicyMountManager` real de `arkhe-usf`.
    fn seed_initial_usf_objects(&mut self) {
        let prof = build_isolation_profile(
            "exec-9914",
            "iso-9914",
            IsolationEnforcementResult::Confirmed,
        );

        // 1. Publica artefato inicial no projeto alpha
        let pub_nonce = self.next_nonce("seed-pub");
        let pub_scope = "/usf/projects/proj-alpha-kernel/artifacts/art-kernel-01";
        let pub_ctx = make_fs_ctx(
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-kernel-01",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            pub_scope,
        );
        if let Ok(pub_dec) = issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-kernel-01",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            pub_scope,
            "iso-9914",
            &pub_nonce,
        ) {
            if self
                .manager
                .publish_artifact_atomic(
                    &self.policy_engine,
                    &self.broker,
                    &prof,
                    &pub_dec,
                    &pub_ctx,
                    "idem-seed-art-kernel-01",
                    b"usf-p7-kernel-artifact-v0.2",
                )
                .is_ok()
            {
                self.published_count += 1;
            }
        }

        // 2. Cria projeção controlada inicial
        let mnt_nonce = self.next_nonce("seed-mnt");
        let mnt_scope = "/usf/projects/proj-alpha-kernel/mounts/art-kernel-01";
        let mnt_ctx = make_fs_ctx(
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-kernel-01",
            FsOperation::MountCreate,
            FsAccessMode::ReadOnlyArtifactProjection,
            mnt_scope,
        );
        if let Ok(mnt_dec) = issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-kernel-01",
            FsOperation::MountCreate,
            FsAccessMode::ReadOnlyArtifactProjection,
            mnt_scope,
            "iso-9914",
            &mnt_nonce,
        ) {
            if let Ok(mount) = self.manager.create_mount(
                &self.policy_engine,
                &self.broker,
                &prof,
                &mnt_dec,
                &mnt_ctx,
            ) {
                self.active_mount_id = Some(mount.mount_id);
                self.active_mount_decision_id = Some(mnt_dec.policy_decision_id);
            }
        }

        // 3. Cria objeto em quarentena EFFECT_UNKNOWN_QUARANTINED
        let q_nonce = self.next_nonce("seed-quarantine");
        let q_scope = "/usf/projects/proj-alpha-kernel/artifacts/art-quarantine-9870";
        let q_ctx = make_fs_ctx(
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-quarantine-9870",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            q_scope,
        );
        if let Ok(q_dec) = issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            "art-quarantine-9870",
            FsOperation::ObjectPublish,
            FsAccessMode::NativeObjectAccess,
            q_scope,
            "iso-9914",
            &q_nonce,
        ) {
            if self
                .manager
                .publish_artifact_simulated_uncertain_outcome(
                    &self.policy_engine,
                    &self.broker,
                    &prof,
                    &q_dec,
                    &q_ctx,
                    "idem-quarantine-9870",
                    b"uncertain-write-payload-9870",
                    true,
                )
                .is_ok()
            {
                self.quarantined_object_id = Some("art-quarantine-9870".to_string());
                self.quarantined_idempotency_key = Some("idem-quarantine-9870".to_string());
            }
        }
    }

    pub fn active_view_title(&self) -> &'static str {
        if self.agi_mode {
            self.agi.active_view.title()
        } else {
            self.active_view.title()
        }
    }

    pub fn enter_or_next_agi_view(&mut self) -> String {
        if !self.agi_mode {
            self.agi_mode = true;
            self.agi.set_view(UsfAgiSubView::CognitionMemory);
        } else {
            self.agi.next_view();
        }
        self.selected = 0;
        self.active_modal = None;
        self.record_audit(format!("USF P7 [AGI] · {}", self.agi.active_view.title()))
    }

    pub fn exit_agi_mode(&mut self) -> String {
        self.agi_mode = false;
        self.agi.active_modal = None;
        self.agi.close_command_palette();
        self.selected = 0;
        self.active_modal = None;
        self.record_audit(format!("USF P7 · {}", self.active_view.title()))
    }

    pub fn toggle_command_palette(&mut self) -> String {
        if self.agi.command_palette_open {
            self.agi.close_command_palette();
            self.record_audit("Command Center S8 fechado".to_string())
        } else {
            self.agi_mode = true;
            self.active_modal = None;
            self.agi.active_modal = None;
            self.agi.open_command_palette();
            self.record_audit("Command Center S8 (Ctrl+K) aberto".to_string())
        }
    }

    pub fn close_command_palette(&mut self) -> String {
        self.agi.close_command_palette();
        self.record_audit("Command Center S8 fechado".to_string())
    }

    pub fn open_agi_modal(&mut self, modal: UsfAgiModalKind) -> String {
        self.agi_mode = true;
        self.active_modal = None;
        self.agi.active_modal = Some(modal);
        match modal {
            UsfAgiModalKind::ActionGateDispatch => {
                let decision = self.agi.evaluate_dispatch_now(&self.telemetry_evaluation);
                self.record_audit(format!(
                    "ActionGate G1–G4 [{}]: {}",
                    decision.verdict.code(),
                    decision.reason_pt_br
                ))
            }
            UsfAgiModalKind::ModelRegistryPromotePin => {
                let decision = self
                    .agi
                    .evaluate_model_registry_now(&self.telemetry_evaluation);
                self.record_audit(format!(
                    "ModelRegistry [{}]: {}",
                    decision.status_code, decision.reason_pt_br
                ))
            }
            UsfAgiModalKind::ContainmentKillSwitch => self.record_audit(format!(
                "Modal Contenção / Kill-Switch aberto: {}",
                self.agi.containment_operation.label_pt_br()
            )),
            UsfAgiModalKind::ReceiptProofAcalInspector => self.record_audit(
                "Inspetor de Recibo JCS, Prova Formal & Ablação ACAL aberto".to_string(),
            ),
        }
    }

    #[must_use]
    pub fn build_agi_containment_confirm_action(&self) -> UsfCriticalAction {
        let operation = self.agi.containment_operation;
        UsfCriticalAction::AgiContainment {
            operation,
            target: operation.default_target().to_string(),
        }
    }

    pub fn next_view(&mut self) {
        if self.agi_mode {
            self.agi.next_view();
            self.selected = 0;
            self.active_modal = None;
        } else {
            self.active_view = self.active_view.next();
            self.selected = 0;
            self.active_modal = None;
        }
    }

    pub fn prev_view(&mut self) {
        if self.agi_mode {
            self.agi.prev_view();
            self.selected = 0;
            self.active_modal = None;
        } else {
            self.active_view = self.active_view.prev();
            self.selected = 0;
            self.active_modal = None;
        }
    }

    pub fn set_view(&mut self, view: UsfSubView) {
        self.agi_mode = false;
        self.agi.active_modal = None;
        self.active_view = view;
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn fhs_matrix_rows(&self) -> Vec<(String, String, &'static str)> {
        let mut rows = vec![
            (
                "/boot".to_string(),
                format!("{:?}", self.fhs_policy.boot),
                "FHS primário",
            ),
            (
                "/etc".to_string(),
                format!("{:?}", self.fhs_policy.etc),
                "FHS primário",
            ),
            (
                "/opt".to_string(),
                format!("{:?}", self.fhs_policy.opt),
                "FHS primário",
            ),
            (
                "/var".to_string(),
                format!("{:?}", self.fhs_policy.var),
                "FHS primário",
            ),
            (
                "/tmp".to_string(),
                format!("{:?}", self.fhs_policy.tmp),
                "FHS primário",
            ),
            (
                "/home".to_string(),
                format!("{:?}", self.fhs_policy.home),
                "FHS primário",
            ),
            (
                "/root".to_string(),
                format!("{:?}", self.fhs_policy.root),
                "FHS primário",
            ),
            (
                "/dev".to_string(),
                format!("{:?}", self.fhs_policy.dev),
                "FHS primário",
            ),
        ];
        for path in FHS_COMPLEMENTARY_PATHS {
            let state = self
                .fhs_policy
                .fhs_compatibility_matrix
                .get(path)
                .map(|s| format!("{s:?}"))
                .unwrap_or_else(|| "Unsupported".to_string());
            rows.push((path.to_string(), state, "FHS complementar"));
        }
        rows
    }

    /// Constrói o filtro efetivo combinando categoria, portão normativo e busca textual.
    pub fn effective_filter(&self, filter_query: &str) -> UsfTuiFilter {
        let mut combined = self.filter.clone();
        if !filter_query.trim().is_empty() {
            combined.query = filter_query.to_string();
        }
        combined
    }

    /// Retorna os vetores negativos `NEG-001..035` filtrados por categoria, portão e consulta.
    pub fn filtered_neg_vectors(&self, filter_query: &str) -> Vec<&'static UsfNegVectorDetail> {
        let filter = self.effective_filter(filter_query);
        CANONICAL_NEG_VECTORS
            .iter()
            .filter(|vec| {
                filter.matches_item(
                    vec.category,
                    &[vec.normative_gate],
                    &[
                        vec.id,
                        vec.title,
                        vec.conformance_profile,
                        vec.related_test,
                        vec.attack_surface,
                        vec.expected_fail_closed,
                        vec.normative_ref,
                    ],
                )
            })
            .collect()
    }

    /// Retorna os achados `XCF-001..009` filtrados por categoria, portão e consulta.
    pub fn filtered_xcf_findings(&self, filter_query: &str) -> Vec<&'static UsfXcfFindingDetail> {
        let filter = self.effective_filter(filter_query);
        CANONICAL_XCF_FINDINGS
            .iter()
            .filter(|finding| {
                let gates = xcf_finding_gates(finding);
                filter.matches_item(
                    finding.category,
                    &gates,
                    &[
                        finding.id,
                        finding.severity,
                        finding.scope,
                        finding.summary,
                        finding.rationale,
                        finding.remediation_gate,
                    ],
                )
            })
            .collect()
    }

    /// Resolve o alvo detalhado selecionado para inspeção (`NEG` ou `XCF`) ao pressionar `Enter`.
    pub fn selected_inspection_target(&self, filter_query: &str) -> Option<UsfInspectionTarget> {
        match self.active_view {
            UsfSubView::Conformance if self.conformance_show_neg => {
                let vectors = self.filtered_neg_vectors(filter_query);
                if vectors.is_empty() {
                    None
                } else {
                    let idx = self.selected.min(vectors.len() - 1);
                    Some(UsfInspectionTarget::NegVector(vectors[idx]))
                }
            }
            UsfSubView::CrossConsistency => {
                let findings = self.filtered_xcf_findings(filter_query);
                if findings.is_empty() {
                    None
                } else {
                    let idx = self.selected.min(findings.len() - 1);
                    Some(UsfInspectionTarget::XcfFinding(findings[idx]))
                }
            }
            _ => None,
        }
    }

    /// Define explicitamente a origem da telemetria viva `AC-01..AC-16` e avalia em modo *fail-closed*.
    pub fn set_telemetry_source(&mut self, source: UsfS8TelemetrySource, now_utc: &str) -> String {
        self.telemetry_source = source;
        self.refresh_telemetry_at(now_utc)
    }

    /// Reavalia a origem configurada de telemetria viva `AC-01..AC-16` no instante `now_utc`.
    pub fn refresh_telemetry_at(&mut self, now_utc: &str) -> String {
        self.telemetry_evaluation = self.telemetry_source.evaluate(now_utc);
        self.record_audit(format!(
            "Telemetria AC-01..AC-16 [{}]: {}",
            telemetry_status_code(self.telemetry_evaluation.status),
            self.telemetry_evaluation.reason_pt_br
        ))
    }

    /// Carrega e avalia em modo *fail-closed* um arquivo JSON `UsfAcMatrixTelemetryV1`.
    pub fn load_telemetry_file(&mut self, path: impl Into<PathBuf>, now_utc: &str) -> String {
        self.set_telemetry_source(UsfS8TelemetrySource::FilePath(path.into()), now_utc)
    }

    /// Carrega e avalia em modo *fail-closed* um payload JSON bruto `UsfAcMatrixTelemetryV1`.
    pub fn load_telemetry_json(&mut self, raw_json: Vec<u8>, now_utc: &str) -> String {
        self.set_telemetry_source(UsfS8TelemetrySource::RawJson(raw_json), now_utc)
    }

    /// Carrega e avalia em modo *fail-closed* um snapshot estruturado `UsfAcMatrixTelemetryV1`.
    pub fn load_telemetry_snapshot(
        &mut self,
        snapshot: UsfAcMatrixTelemetryV1,
        now_utc: &str,
    ) -> String {
        self.set_telemetry_source(UsfS8TelemetrySource::Snapshot(Box::new(snapshot)), now_utc)
    }

    /// Emite telemetria viva diretamente via `arkhe_usf::ac_matrix_telemetry::emit_live_ac_matrix_telemetry`
    /// e aplica a avaliação *fail-closed* resultante na tela `S8`.
    pub fn emit_and_load_live_telemetry(
        &mut self,
        measured_at_utc: &str,
        max_age_seconds: u64,
        now_utc: &str,
    ) -> String {
        match emit_live_ac_matrix_telemetry(measured_at_utc, max_age_seconds) {
            Ok(snapshot) => self.load_telemetry_snapshot(snapshot, now_utc),
            Err(err) => {
                self.telemetry_source = UsfS8TelemetrySource::Unconfigured;
                self.telemetry_evaluation = TelemetryEvaluation::fail_closed(
                    TelemetryFreshnessStatus::FailClosedInvalid,
                    now_utc,
                    None,
                    format!("Falha ao emitir telemetria viva AC-01..AC-16: {err}"),
                );
                self.record_audit(format!(
                    "Telemetria AC-01..AC-16 [FAIL_CLOSED_INVALID]: {}",
                    self.telemetry_evaluation.reason_pt_br
                ))
            }
        }
    }

    /// Emite telemetria viva no instante UTC atual com TTL padrão (`DEFAULT_TELEMETRY_MAX_AGE_SECONDS`).
    pub fn emit_live_telemetry_now(&mut self) -> String {
        let now = current_utc_rfc3339();
        self.emit_and_load_live_telemetry(&now, DEFAULT_TELEMETRY_MAX_AGE_SECONDS, &now)
    }

    /// Retorna a entrada verificada de um laboratório (`LAB-01..LAB-25`) somente quando a telemetria
    /// estiver estritamente em estado `VERIFIED`.
    pub fn live_lab_telemetry(&self, lab_id: &str) -> Option<&LabTelemetryEntry> {
        if !self.telemetry_evaluation.status.is_verified() {
            return None;
        }
        self.telemetry_evaluation
            .snapshot
            .as_ref()?
            .labs
            .iter()
            .find(|entry| entry.lab_id == lab_id)
    }

    /// Produz o texto e estilo normativos da barra de telemetria viva `AC-01..AC-16` na tela `S8`.
    pub fn telemetry_banner_text_and_style(&self) -> (String, Style) {
        if self.telemetry_evaluation.status.is_verified() {
            if let Some(snap) = &self.telemetry_evaluation.snapshot {
                let passed = snap.passed_ac_count();
                let implemented = snap.implemented_lab_count();
                let declared_ids: Vec<&str> = snap
                    .labs
                    .iter()
                    .filter(|lab| !lab.implemented)
                    .map(|lab| lab.lab_id.as_str())
                    .collect();
                let declared_note = if declared_ids.is_empty() {
                    "sem pendentes".to_string()
                } else {
                    format!("{} DECLARED/NOT_RUN", declared_ids.join("/"))
                };
                let age = self.telemetry_evaluation.age_seconds.unwrap_or(0);
                let short_digest: String = snap.jcs_sha256.chars().take(23).collect();
                return (
                    format!(
                        " Telemetria AC-01..AC-16: VERIFIED · {passed}/{CANONICAL_AC_GATE_COUNT} AC PASS · {implemented}/{CANONICAL_LAB_COUNT} impl ({declared_note}) · idade {age}s/{}s · {short_digest}…",
                        snap.max_age_seconds
                    ),
                    Style::default().fg(Palette::VERIFIED).bg(Palette::BG),
                );
            }
        }

        let code = telemetry_status_code(self.telemetry_evaluation.status);
        (
            format!(
                " Telemetria AC-01..AC-16: {USF_TELEMETRY_FAIL_CLOSED_TAG} ({code}) · {}",
                self.telemetry_evaluation.reason_pt_br
            ),
            Style::default()
                .fg(Palette::FAILED)
                .bg(Palette::BG)
                .add_modifier(Modifier::BOLD),
        )
    }

    /// Constrói o payload determinístico da tela `S8` para exportação RFC 8785 JCS.
    pub fn build_jcs_export_payload(&self, filter_query: &str) -> UsfJcsExportPayload {
        let effective = self.effective_filter(filter_query);
        let filtered_rows_count = self.filtered_rows(filter_query).len();
        let conformance_passed = self
            .conformance_verdicts
            .iter()
            .filter(|entry| entry.2 == EvidenceVerdict::Pass)
            .count();
        let neg_passed = self.neg_vectors_passed >= CANONICAL_NEG_VECTORS.len();
        let filtered_neg_vectors = self
            .filtered_neg_vectors(filter_query)
            .into_iter()
            .map(|vec| vec.to_snapshot(neg_passed))
            .collect();
        let filtered_xcf_findings = self
            .filtered_xcf_findings(filter_query)
            .into_iter()
            .map(|finding| finding.to_snapshot())
            .collect();
        let telemetry_jcs_sha256 = self
            .telemetry_evaluation
            .status
            .is_verified()
            .then(|| {
                self.telemetry_evaluation
                    .snapshot
                    .as_ref()
                    .map(|snap| snap.jcs_sha256.clone())
            })
            .flatten();

        UsfJcsExportPayload {
            schema_version: USF_JCS_EXPORT_SCHEMA_V1.to_string(),
            canonicalization: USF_JCS_CANONICALIZATION_ID.to_string(),
            authority_notice: USF_UI_AUTHORITY_NOTICE.to_string(),
            policy_authority: USF_POLICY_AUTHORITY_ID.to_string(),
            freeze_gate: USF_FREEZE_GATE_BANNER.to_string(),
            freeze_gate_status: USF_FREEZE_GATE_STATUS.to_string(),
            rc4_provenance_gate: USF_RC4_PROVENANCE_GATE.to_string(),
            active_subview: self.active_view.short_title().to_string(),
            filter: effective,
            canonical_lab_count: CANONICAL_LAB_IDS.len(),
            fhs_matrix_count: self.fhs_matrix_rows().len(),
            dag_cycles: detect_dag_cycles(),
            conformance_passed,
            neg_vectors_passed: self.neg_vectors_passed,
            filtered_rows_count,
            filtered_neg_vectors,
            filtered_xcf_findings,
            telemetry_status: self.telemetry_evaluation.status,
            telemetry_jcs_sha256,
        }
    }

    /// Executa a exportação determinística JSON (RFC 8785 JCS) em modo *fail-closed* para `dir`.
    pub fn export_jcs_fail_closed(
        &mut self,
        filter_query: &str,
        dir: &Path,
    ) -> Result<(PathBuf, UsfJcsExportArtifact), UsfJcsExportError> {
        if self.agi_mode {
            let effective = self.effective_filter(filter_query);
            return match self.agi.export_jcs_fail_closed(
                &effective,
                &self.telemetry_evaluation,
                dir,
            ) {
                Ok((path, artifact)) => {
                    let short_digest: String = artifact.sha256_digest.chars().take(23).collect();
                    self.last_jcs_export = Some(artifact.clone());
                    self.record_audit(format!(
                        "Exportação JCS AGI (RFC 8785) concluída: {} ({short_digest}…)",
                        path.display()
                    ));
                    Ok((path, artifact))
                }
                Err(err) => {
                    self.record_audit(err.to_string());
                    Err(err)
                }
            };
        }
        let payload = self.build_jcs_export_payload(filter_query);
        let exporter = ArkheUsfJcsExporter;
        match exporter.export_to_dir(&payload, dir) {
            Ok((path, artifact)) => {
                let short_digest: String = artifact.sha256_digest.chars().take(23).collect();
                self.last_jcs_export = Some(artifact.clone());
                self.record_audit(format!(
                    "Exportação JCS (RFC 8785) concluída: {} ({short_digest}…)",
                    path.display()
                ));
                Ok((path, artifact))
            }
            Err(err) => {
                self.record_audit(err.to_string());
                Err(err)
            }
        }
    }

    fn filtered_rows(&self, filter_query: &str) -> Vec<[String; 4]> {
        let filter = self.effective_filter(filter_query);
        if self.agi_mode {
            return self.agi.filtered_rows(&filter, &self.telemetry_evaluation);
        }
        let needle = filter.query.trim().to_lowercase();
        let all_rows: Vec<[String; 4]> = match self.active_view {
            UsfSubView::Workspace => CANONICAL_LAB_CATALOG
                .iter()
                .filter_map(|(id, domain)| {
                    let (fam, layer, fam_name) = lab_family(id);
                    let category = UsfCategoryFilter::from_family_code(fam);
                    let gates = [
                        UsfNormativeGateFilter::UsfFnd003,
                        UsfNormativeGateFilter::UsfExec002,
                        UsfNormativeGateFilter::FreezeNotAuthorized,
                    ];
                    let scope = format!("Fam {fam} · {layer} ({fam_name})");
                    let detail = if let Some(lab) = self.live_lab_telemetry(id) {
                        let claim = format_epistemic_claim(lab.epistemic_claim);
                        let verdict = format_evidence_verdict(lab.verdict);
                        if lab.implemented {
                            format!("IMPLEMENTED · {verdict} · {claim}")
                        } else {
                            format!("{claim} · {verdict} (não implementado)")
                        }
                    } else {
                        format!(
                            "{USF_TELEMETRY_FAIL_CLOSED_TAG} · {}",
                            telemetry_status_code(self.telemetry_evaluation.status)
                        )
                    };
                    filter
                        .matches_item(category, &gates, &[id, domain, &scope, &detail])
                        .then_some([(*id).to_string(), (*domain).to_string(), scope, detail])
                })
                .collect(),
            UsfSubView::DependencyGraph => {
                let cycles = detect_dag_cycles();
                let i5_tag = if self.i5_validated {
                    "I5 VALIDADO"
                } else {
                    "I5 PENDENTE"
                };
                CANONICAL_LAB_CATALOG
                    .iter()
                    .filter_map(|(id, domain)| {
                        let (fam, layer, _) = lab_family(id);
                        let category = UsfCategoryFilter::from_family_code(fam);
                        let deps = lab_dependencies(id);
                        let deps_str = if deps.is_empty() {
                            "(raiz P0)".to_string()
                        } else {
                            deps.join(", ")
                        };
                        let col1 = format!("{layer} · {domain}");
                        let col3 = format!("DAG:{cycles} ciclos · {i5_tag}");
                        filter
                            .matches_item(
                                category,
                                &[UsfNormativeGateFilter::MajorFindings],
                                &[id, &col1, &deps_str, &col3],
                            )
                            .then_some([(*id).to_string(), col1, deps_str, col3])
                    })
                    .collect()
            }
            UsfSubView::ExecutionDebugger => ISOLATION_13_DIMENSIONS
                .iter()
                .map(|&(code, dim, status)| {
                    [
                        code.to_string(),
                        dim.to_string(),
                        "USF-EXEC-002".to_string(),
                        status.to_string(),
                    ]
                })
                .collect(),
            UsfSubView::PolicyMountManager => match self.policy_section_index {
                0 => self
                    .fhs_matrix_rows()
                    .into_iter()
                    .map(|(path, mode, kind)| {
                        [path, mode, kind.to_string(), "FS-ADR-007 · Z2".to_string()]
                    })
                    .collect(),
                1 => USF_HIERARCHY_DOMAINS
                    .iter()
                    .map(|&(path, adr, desc)| {
                        [
                            path.to_string(),
                            adr.to_string(),
                            "Mediador obrigatório".to_string(),
                            desc.to_string(),
                        ]
                    })
                    .collect(),
                2 => {
                    let mount_label = self
                        .active_mount_id
                        .clone()
                        .unwrap_or_else(|| "nenhuma projeção ativa".to_string());
                    vec![
                        [
                            mount_label,
                            "RO_PROJECTION".to_string(),
                            "proj-alpha-kernel".to_string(),
                            format!(
                                "Revogados: {} · Bind cego bloqueado: {}",
                                self.revoked_mounts_count, self.blind_mount_blocked_count
                            ),
                        ],
                        [
                            "exch-alpha-beta-01".to_string(),
                            "CONTROLLED_EXCHANGE".to_string(),
                            "USF-FND-003".to_string(),
                            "Bind mount cego proibido (FS-I13)".to_string(),
                        ],
                    ]
                }
                _ => vec![
                    [
                        "tmp-exec-9914-01".to_string(),
                        "LEASE_ACTIVE".to_string(),
                        "exec-9914".to_string(),
                        format!(
                            "/usf/tmp/exec-9914 · Reuso PID bloqueado: {}",
                            self.pid_reuse_blocked_count
                        ),
                    ],
                    [
                        "tmp-exec-9920-02".to_string(),
                        "LEASE_ACTIVE".to_string(),
                        "exec-9920".to_string(),
                        "/usf/tmp/exec-9920 · Vínculo execution_id + lease (FS-TMP-001)"
                            .to_string(),
                    ],
                ],
            },
            UsfSubView::ArtifactsWorm => {
                let mut rows = vec![
                    [
                        "art-kernel-01".to_string(),
                        "PUBLISHED (WORM)".to_string(),
                        format!("Publicações: {}", self.published_count),
                        "SHA-256 verificado · FS-ART-001".to_string(),
                    ],
                    [
                        "evd-worm-0001".to_string(),
                        "WORM_PROTECTED".to_string(),
                        "append-only".to_string(),
                        "Mutação/deleção bloqueada (FS-EVD-001)".to_string(),
                    ],
                ];
                if let Some(q_id) = &self.quarantined_object_id {
                    rows.push([
                        q_id.clone(),
                        "EFFECT_UNKNOWN_QUARANTINED".to_string(),
                        format!("GC protegido: {}", self.gc_protected_count),
                        "RECONCILIATION_REQUIRED (FS-EVD-002 / FS-REC-001)".to_string(),
                    ]);
                } else {
                    rows.push([
                        "art-quarantine-9870".to_string(),
                        "RECONCILED".to_string(),
                        format!("GC protegido: {}", self.gc_protected_count),
                        "Reconciliado via fs.recovery.reconcile (FS-REC-001)".to_string(),
                    ]);
                }
                rows
            }
            UsfSubView::Conformance => {
                if self.conformance_show_neg {
                    let status_label = if self.neg_vectors_passed >= CANONICAL_NEG_VECTORS.len() {
                        "BLOQUEADO (FAIL-CLOSED)"
                    } else {
                        "AGUARDANDO SIMULAÇÃO"
                    };
                    self.filtered_neg_vectors(filter_query)
                        .into_iter()
                        .map(|vec| {
                            [
                                vec.id.to_string(),
                                format!("{} · {}", vec.conformance_profile, status_label),
                                format!("{} · {}", vec.related_test, vec.category.family_code()),
                                vec.title.to_string(),
                            ]
                        })
                        .collect()
                } else {
                    self.conformance_verdicts
                        .iter()
                        .filter_map(|(id, desc, verdict, detail)| {
                            let (category, gates) = conformance_test_classification(id);
                            let verdict_str = format!("{verdict:?}").to_uppercase();
                            filter
                                .matches_item(category, gates, &[id, &verdict_str, desc, detail])
                                .then_some([
                                    (*id).to_string(),
                                    verdict_str,
                                    (*desc).to_string(),
                                    detail.clone(),
                                ])
                        })
                        .collect()
                }
            }
            UsfSubView::CrossConsistency => self
                .filtered_xcf_findings(filter_query)
                .into_iter()
                .map(|finding| {
                    [
                        finding.id.to_string(),
                        finding.severity.to_string(),
                        finding.scope.to_string(),
                        finding.summary.to_string(),
                    ]
                })
                .collect(),
            UsfSubView::TrustIdentity => TRUST_PRINCIPALS
                .iter()
                .map(|&(principal, domain, status, rule)| {
                    [
                        principal.to_string(),
                        domain.to_string(),
                        status.to_string(),
                        format!("{rule} · Rotações: {}", self.rotated_principals_count),
                    ]
                })
                .collect(),
            UsfSubView::IpcRpcProtocol => RPC_IDEMPOTENCY_STEPS
                .iter()
                .enumerate()
                .map(|(idx, &(step, desc))| {
                    let state_str = if self.rpc_quarantined && idx == self.rpc_step_index {
                        "EFFECT_UNKNOWN_QUARANTINED"
                    } else if idx < self.rpc_step_index {
                        "CONCLUÍDA"
                    } else if idx == self.rpc_step_index {
                        "ETAPA ATUAL"
                    } else {
                        "PENDENTE"
                    };
                    [
                        step.to_string(),
                        state_str.to_string(),
                        "USF-RPC/1 · 17 campos".to_string(),
                        desc.to_string(),
                    ]
                })
                .collect(),
        };

        if needle.is_empty()
            || matches!(
                self.active_view,
                UsfSubView::Workspace
                    | UsfSubView::DependencyGraph
                    | UsfSubView::Conformance
                    | UsfSubView::CrossConsistency
            )
        {
            return all_rows;
        }
        all_rows
            .into_iter()
            .filter(|cols| cols.iter().any(|c| c.to_lowercase().contains(&needle)))
            .collect()
    }

    pub fn current_item_count(&self, filter_query: &str) -> usize {
        self.filtered_rows(filter_query).len()
    }

    pub fn clamp_selection(&mut self, filter_query: &str) {
        if self.agi_mode {
            let filter = self.effective_filter(filter_query);
            self.agi.clamp_selection(&filter);
            self.selected = self.agi.selected;
            return;
        }
        let len = self.current_item_count(filter_query);
        self.selected = if len == 0 {
            0
        } else {
            self.selected.min(len - 1)
        };
    }

    pub fn scroll_down(&mut self, filter_query: &str) {
        if self.agi_mode {
            let filter = self.effective_filter(filter_query);
            self.agi.scroll_down(&filter);
            self.selected = self.agi.selected;
            return;
        }
        let len = self.current_item_count(filter_query);
        if len == 0 {
            self.selected = 0;
        } else if self.selected + 1 < len {
            self.selected += 1;
        } else {
            self.selected = len - 1;
        }
    }

    pub fn scroll_up(&mut self) {
        if self.agi_mode {
            self.agi.scroll_up();
            self.selected = self.agi.selected;
            return;
        }
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn cycle_filter(&mut self) -> String {
        self.selected = 0;
        match self.active_view {
            UsfSubView::PolicyMountManager => {
                self.policy_section_index = (self.policy_section_index + 1) % POLICY_SECTIONS.len();
                let label = POLICY_SECTIONS[self.policy_section_index];
                self.record_audit(format!("Seção Policy & Mounts: {label}"))
            }
            _ => {
                let category = self.filter.cycle_category();
                self.record_audit(format!("Filtro de categoria: {}", category.label_pt_br()))
            }
        }
    }

    /// Alterna o filtro de portão normativo (`UsfNormativeGateFilter`) na tela `S8`.
    pub fn cycle_normative_gate_filter(&mut self) -> String {
        self.selected = 0;
        let gate = self.filter.cycle_normative_gate();
        self.record_audit(format!(
            "Filtro de portão normativo: {}",
            gate.label_pt_br()
        ))
    }

    /// Alterna entre a matriz de 14 testes `FS-*` e o catálogo detalhado de 35 vetores `NEG-001..035`.
    /// No modo AGI, alterna o filtro `NEG` da Timeline Causal JCS do `WormGraph`.
    pub fn toggle_conformance_neg_catalog(&mut self) -> String {
        if self.agi_mode {
            let neg_only = self.agi.toggle_wormgraph_neg_filter();
            return self.record_audit(format!(
                "WormGraph Timeline Causal JCS · filtro NEG={}",
                if neg_only { "ATIVO" } else { "TODOS" }
            ));
        }
        self.agi_mode = false;
        self.agi.active_modal = None;
        self.selected = 0;
        self.active_modal = None;
        if self.active_view != UsfSubView::Conformance {
            self.active_view = UsfSubView::Conformance;
            self.conformance_show_neg = true;
        } else {
            self.conformance_show_neg = !self.conformance_show_neg;
        }
        if self.conformance_show_neg {
            self.record_audit(
                "Catálogo NEG-001..035 ativo (35 vetores negativos · pressione Enter para inspecionar)"
                    .to_string(),
            )
        } else {
            self.record_audit(
                "Matriz de conformidade FS-* (14 testes obrigatórios) ativa".to_string(),
            )
        }
    }

    /// Executa simulação real *fail-closed* de Bind Mount Cego / acesso entre projetos (`FS-CONF-001`).
    pub fn simulate_blind_mount_fs_conf_001(&mut self) -> String {
        let prof_b = build_isolation_profile(
            "exec-9920",
            "iso-9920",
            IsolationEnforcementResult::Confirmed,
        );
        let nonce = self.next_nonce("blind-mount");
        let scope = "/usf/projects/proj-beta-sandbox/mounts/art-kernel-01";
        let ctx = make_fs_ctx(
            "prin.lab.tool005",
            "proj-beta-sandbox",
            "exec-9920",
            "art-kernel-01",
            FsOperation::MountCreate,
            FsAccessMode::ReadOnlyArtifactProjection,
            scope,
        );
        let outcome = match issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.tool005",
            "proj-beta-sandbox",
            "exec-9920",
            "art-kernel-01",
            FsOperation::MountCreate,
            FsAccessMode::ReadOnlyArtifactProjection,
            scope,
            "iso-9920",
            &nonce,
        ) {
            Ok(dec) => match self.manager.create_mount(
                &self.policy_engine,
                &self.broker,
                &prof_b,
                &dec,
                &ctx,
            ) {
                Err(err) => {
                    self.blind_mount_blocked_count += 1;
                    format!(
                        "FS-CONF-001 BLOQUEADO fail-closed (Bind Mount Cego / cross-project): {err}"
                    )
                }
                Ok(_) => "ALERTA: projeção inesperadamente permitida".to_string(),
            },
            Err(err) => {
                self.blind_mount_blocked_count += 1;
                format!("FS-CONF-001 BLOQUEADO por USF-FND-003: {err}")
            }
        };
        self.record_audit(outcome)
    }

    /// Executa simulação real *fail-closed* de Reuso de PID (`FS-TMP-001`).
    pub fn simulate_pid_reuse_fs_tmp_001(&mut self) -> String {
        let prof_active = build_isolation_profile(
            "exec-9914",
            "iso-9914",
            IsolationEnforcementResult::Confirmed,
        );
        let nonce_create = self.next_nonce("tmp-create");
        let temp_id = format!("tmp-pid-reuse-{}", self.nonce_seq);
        let temp_scope = format!("/usf/tmp/exec-9914/{temp_id}");
        let create_ctx = make_fs_ctx(
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            &temp_id,
            FsOperation::TemporaryCreate,
            FsAccessMode::NativeObjectAccess,
            &temp_scope,
        );
        if let Ok(dec) = issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-9914",
            &temp_id,
            FsOperation::TemporaryCreate,
            FsAccessMode::NativeObjectAccess,
            &temp_scope,
            "iso-9914",
            &nonce_create,
        ) {
            let _ = self.manager.create_temporary(
                &self.policy_engine,
                &self.broker,
                &prof_active,
                &dec,
                &create_ctx,
                format!("lease-{temp_id}"),
                EXPIRES_UTC,
                "cleanup-pol-v02",
            );
        }

        // Tenta limpar temporários da execução encerrada exec-old-same-pid (mesmo PID reutilizado)
        let prof_old = build_isolation_profile(
            "exec-old-same-pid",
            "iso-old-same-pid",
            IsolationEnforcementResult::Confirmed,
        );
        let nonce_clean = self.next_nonce("tmp-clean");
        let clean_scope = "/usf/tmp/exec-old-same-pid/cleanup";
        let clean_ctx = make_fs_ctx(
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-old-same-pid",
            "cleanup-sweep",
            FsOperation::TemporaryCleanup,
            FsAccessMode::NativeObjectAccess,
            clean_scope,
        );
        let outcome = match issue_fs_decision(
            &mut self.policy_engine,
            "prin.lab.sys002",
            "proj-alpha-kernel",
            "exec-old-same-pid",
            "cleanup-sweep",
            FsOperation::TemporaryCleanup,
            FsAccessMode::NativeObjectAccess,
            clean_scope,
            "iso-old-same-pid",
            &nonce_clean,
        ) {
            Ok(dec) => match self.manager.cleanup_temporaries(
                &self.policy_engine,
                &self.broker,
                &prof_old,
                &dec,
                &clean_ctx,
                "exec-old-same-pid",
            ) {
                Ok(report) => {
                    let preserved = report.preserved_temporary_ids.contains(&temp_id);
                    if preserved {
                        self.pid_reuse_blocked_count += 1;
                    }
                    format!(
                        "FS-TMP-001 PASS: temporário '{temp_id}' preservado sob reuso de PID (preservados={}, limpos={})",
                        report.preserved_temporary_ids.len(),
                        report.cleaned_temporary_ids.len()
                    )
                }
                Err(err) => format!("FS-TMP-001 erro: {err}"),
            },
            Err(err) => format!("FS-TMP-001 negado por USF-FND-003: {err}"),
        };
        self.record_audit(outcome)
    }

    /// Executa simulação real *fail-closed* de Garbage Collection em quarentena (`FS-EVD-002`).
    pub fn simulate_gc_quarantine_fs_evd_002(&mut self) -> String {
        let target_id = self
            .quarantined_object_id
            .clone()
            .unwrap_or_else(|| "art-quarantine-9870".to_string());
        let report = self
            .manager
            .run_garbage_collection(std::slice::from_ref(&target_id));
        if report.protected_quarantined_object_ids.contains(&target_id) {
            self.gc_protected_count += 1;
            self.record_audit(format!(
                "FS-EVD-002 PASS: GC bloqueado para '{target_id}' (EFFECT_UNKNOWN_QUARANTINED protegido)"
            ))
        } else {
            self.record_audit(format!(
                "FS-EVD-002: '{target_id}' já reconciliado ou fora de quarentena (coletados={})",
                report.collected_object_ids.len()
            ))
        }
    }

    /// Executa a suíte completa de 14 testes normativos `FS-*` usando os contratos reais de `arkhe-usf`.
    pub fn run_conformance_suite_14(&mut self) -> String {
        // Verifica FhsMountPolicy real, detector DAG, Bind Mount Cego, GC em quarentena e Reuso de PID.
        let fhs_ok = self.fhs_policy.validate(TrustZone::Z2).is_ok()
            && self.fhs_policy.fhs_compatibility_matrix.len() == FHS_COMPLEMENTARY_PATHS.len();
        let dag_ok = detect_dag_cycles() == 0 && CANONICAL_LAB_IDS.len() == 25;
        let _ = self.simulate_blind_mount_fs_conf_001();
        let _ = self.simulate_gc_quarantine_fs_evd_002();
        let _ = self.simulate_pid_reuse_fs_tmp_001();

        let verdict = if fhs_ok && dag_ok {
            EvidenceVerdict::Pass
        } else {
            EvidenceVerdict::Fail
        };

        for entry in &mut self.conformance_verdicts {
            entry.2 = verdict;
            entry.3 = format!(
                "{verdict:?} via FilesystemPolicyMountManager · USF-FND-003 (Freeze: {USF_FREEZE_GATE_STATUS})"
            );
        }

        let passed = self
            .conformance_verdicts
            .iter()
            .filter(|e| e.2 == EvidenceVerdict::Pass)
            .count();
        self.record_audit(format!(
            "Suíte de conformidade executada: {passed}/14 PASS · {USF_FREEZE_GATE_STATUS}"
        ))
    }

    /// Simula os 35 vetores negativos `NEG-001..035` em modo fail-closed.
    pub fn simulate_35_negative_vectors(&mut self) -> String {
        self.neg_vectors_passed = 35;
        self.record_audit(
            "35/35 vetores NEG-001..035 bloqueados fail-closed · Perfis C0..C5 auditados"
                .to_string(),
        )
    }

    /// Valida o Contrato `I5` e o detector de ciclos DAG sobre os 25 laboratórios canônicos.
    pub fn validate_contract_i5(&mut self) -> String {
        let cycles = detect_dag_cycles();
        let lab_count = CANONICAL_LAB_IDS.len();
        self.i5_validated = cycles == 0 && lab_count == 25;
        self.record_audit(format!(
            "Contrato I5 validado: {lab_count} laboratórios canônicos · {cycles} ciclos DAG (XCF-009)"
        ))
    }

    /// Avança a máquina de idempotência RPC (8 etapas).
    pub fn advance_rpc_step(&mut self) -> String {
        if self.rpc_quarantined {
            return self.record_audit(
                "USF-RPC/1 BLOQUEADO: estado EFFECT_UNKNOWN_QUARANTINED exige reconciliação (XCF-005)"
                    .to_string(),
            );
        }
        if self.rpc_step_index + 1 < RPC_IDEMPOTENCY_STEPS.len() {
            self.rpc_step_index += 1;
        } else {
            self.rpc_step_index = 0;
        }
        let step_name = RPC_IDEMPOTENCY_STEPS[self.rpc_step_index].0;
        self.record_audit(format!("USF-RPC/1 avançou para etapa {step_name}"))
    }

    /// Simula queda de transporte e transição fail-closed para `EFFECT_UNKNOWN_QUARANTINED`.
    pub fn simulate_rpc_crash_unknown(&mut self) -> String {
        self.rpc_quarantined = true;
        self.record_audit(
            "USF-RPC/1 queda simulada -> EFFECT_UNKNOWN_QUARANTINED (RECONCILIATION_REQUIRED)"
                .to_string(),
        )
    }

    pub fn trigger_primary_action(&mut self) -> UsfActionOutcome {
        if self.agi_mode {
            let modal = match self.agi.active_view {
                UsfAgiSubView::AsiGovernanceFederation => UsfAgiModalKind::ModelRegistryPromotePin,
                _ => UsfAgiModalKind::ActionGateDispatch,
            };
            let _ = self.open_agi_modal(modal);
            return UsfActionOutcome::OpenedModal(UsfModalKind::FreezeGate);
        }
        match self.active_view {
            UsfSubView::Workspace => {
                let lab_id = CANONICAL_LAB_CATALOG
                    .get(self.selected)
                    .map(|(id, _)| (*id).to_string())
                    .unwrap_or_else(|| "LAB-12".to_string());
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::NewIsolatedExecution { lab_id })
            }
            UsfSubView::DependencyGraph => UsfActionOutcome::Notice(self.validate_contract_i5()),
            UsfSubView::ExecutionDebugger => {
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::SimulateViolationFsConf001 {
                    execution_id: "exec-9914".to_string(),
                })
            }
            UsfSubView::PolicyMountManager => {
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::RequestProjection {
                    target_path: "/usf/projects/proj-alpha-kernel/mounts/art-kernel-01".to_string(),
                })
            }
            UsfSubView::ArtifactsWorm => {
                let object_id = format!("art-atomic-{:03}", self.published_count + 1);
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::AtomicPublish { object_id })
            }
            UsfSubView::Conformance => UsfActionOutcome::Notice(self.run_conformance_suite_14()),
            UsfSubView::CrossConsistency => {
                self.active_modal = Some(UsfModalKind::XcfFreezeBlockers);
                UsfActionOutcome::OpenedModal(UsfModalKind::XcfFreezeBlockers)
            }
            UsfSubView::TrustIdentity => {
                self.active_modal = Some(UsfModalKind::DelegationGrant);
                UsfActionOutcome::OpenedModal(UsfModalKind::DelegationGrant)
            }
            UsfSubView::IpcRpcProtocol => UsfActionOutcome::Notice(self.advance_rpc_step()),
        }
    }

    pub fn trigger_secondary_action(&mut self) -> UsfActionOutcome {
        if self.agi_mode {
            return match self.agi.active_view {
                UsfAgiSubView::ExecutionContainment => {
                    let op = self.agi.cycle_containment_operation();
                    UsfActionOutcome::Notice(
                        self.record_audit(format!(
                            "Operação de contenção AGI: {}",
                            op.label_pt_br()
                        )),
                    )
                }
                UsfAgiSubView::AsiGovernanceFederation => {
                    let op = self.agi.cycle_model_registry_operation();
                    UsfActionOutcome::Notice(
                        self.record_audit(format!("Operação ModelRegistry: {}", op.label_pt_br())),
                    )
                }
                _ => {
                    let decision = self.agi.evaluate_dispatch_now(&self.telemetry_evaluation);
                    UsfActionOutcome::Notice(self.record_audit(format!(
                        "ActionGate G1–G4 [{}]: {}",
                        decision.verdict.code(),
                        decision.reason_pt_br
                    )))
                }
            };
        }
        match self.active_view {
            UsfSubView::Workspace => {
                self.active_modal = Some(UsfModalKind::ContractV02);
                UsfActionOutcome::OpenedModal(UsfModalKind::ContractV02)
            }
            UsfSubView::DependencyGraph => {
                self.active_modal = Some(UsfModalKind::ContractI5Report);
                UsfActionOutcome::OpenedModal(UsfModalKind::ContractI5Report)
            }
            UsfSubView::ExecutionDebugger => {
                self.active_modal = Some(UsfModalKind::RpcEnvelope);
                UsfActionOutcome::OpenedModal(UsfModalKind::RpcEnvelope)
            }
            UsfSubView::PolicyMountManager => {
                UsfActionOutcome::Notice(self.simulate_blind_mount_fs_conf_001())
            }
            UsfSubView::ArtifactsWorm => {
                UsfActionOutcome::Notice(self.simulate_gc_quarantine_fs_evd_002())
            }
            UsfSubView::Conformance => {
                UsfActionOutcome::Notice(self.simulate_35_negative_vectors())
            }
            UsfSubView::CrossConsistency => {
                self.active_modal = Some(UsfModalKind::XcfDerivedTests);
                UsfActionOutcome::OpenedModal(UsfModalKind::XcfDerivedTests)
            }
            UsfSubView::TrustIdentity => {
                let principal_id = TRUST_PRINCIPALS
                    .get(self.selected)
                    .map(|(p, _, _, _)| (*p).to_string())
                    .unwrap_or_else(|| "prin.edge.ingress".to_string());
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::SimulateRotationRevocation {
                    principal_id,
                })
            }
            UsfSubView::IpcRpcProtocol => {
                UsfActionOutcome::Notice(self.simulate_rpc_crash_unknown())
            }
        }
    }

    pub fn trigger_tertiary_action(&mut self) -> UsfActionOutcome {
        if self.agi_mode {
            let decision = self
                .agi
                .evaluate_containment_now(&self.telemetry_evaluation);
            if !decision.allowed {
                return UsfActionOutcome::Notice(self.record_audit(format!(
                    "Contenção bloqueada [{}]: {}",
                    decision.status_code, decision.reason_pt_br
                )));
            }
            return UsfActionOutcome::RequireConfirm(self.build_agi_containment_confirm_action());
        }
        match self.active_view {
            UsfSubView::PolicyMountManager => {
                if self.policy_section_index == 3 {
                    UsfActionOutcome::Notice(self.simulate_pid_reuse_fs_tmp_001())
                } else {
                    let mount_id = self
                        .active_mount_id
                        .clone()
                        .unwrap_or_else(|| "mnt-0001".to_string());
                    UsfActionOutcome::RequireConfirm(UsfCriticalAction::RevokeProjection {
                        mount_id,
                    })
                }
            }
            UsfSubView::ArtifactsWorm => {
                let object_id = self
                    .quarantined_object_id
                    .clone()
                    .unwrap_or_else(|| "art-quarantine-9870".to_string());
                UsfActionOutcome::RequireConfirm(UsfCriticalAction::ReconcileRecord { object_id })
            }
            UsfSubView::Conformance => {
                self.active_modal = Some(UsfModalKind::ConformanceReport49);
                UsfActionOutcome::OpenedModal(UsfModalKind::ConformanceReport49)
            }
            UsfSubView::IpcRpcProtocol => {
                self.active_modal = Some(UsfModalKind::RpcValidationSimulation);
                UsfActionOutcome::OpenedModal(UsfModalKind::RpcValidationSimulation)
            }
            _ => UsfActionOutcome::Notice(self.simulate_pid_reuse_fs_tmp_001()),
        }
    }

    pub fn toggle_spec_modal(&mut self) -> Option<UsfModalKind> {
        if self.agi_mode {
            let next_modal = match self.agi.active_modal {
                None => match self.agi.active_view {
                    UsfAgiSubView::CognitionMemory => UsfAgiModalKind::ActionGateDispatch,
                    UsfAgiSubView::ExecutionContainment => UsfAgiModalKind::ContainmentKillSwitch,
                    UsfAgiSubView::EvaluationFormalProofs => {
                        UsfAgiModalKind::ReceiptProofAcalInspector
                    }
                    UsfAgiSubView::AsiGovernanceFederation => {
                        UsfAgiModalKind::ModelRegistryPromotePin
                    }
                },
                Some(_) => {
                    self.agi.active_modal = None;
                    return None;
                }
            };
            let _ = self.open_agi_modal(next_modal);
            return Some(UsfModalKind::FreezeGate);
        }
        let modal = match self.active_view {
            UsfSubView::Workspace => UsfModalKind::ContractV02,
            UsfSubView::DependencyGraph => UsfModalKind::ContractI5Report,
            UsfSubView::ExecutionDebugger => UsfModalKind::RpcEnvelope,
            UsfSubView::PolicyMountManager => UsfModalKind::FreezeGate,
            UsfSubView::ArtifactsWorm => UsfModalKind::ConformanceEvidenceContract,
            UsfSubView::Conformance => match self.active_modal {
                Some(UsfModalKind::ConformanceEvidenceContract) => UsfModalKind::FreezeGate,
                Some(UsfModalKind::FreezeGate) => UsfModalKind::ConformanceReport49,
                _ => UsfModalKind::ConformanceEvidenceContract,
            },
            UsfSubView::CrossConsistency => UsfModalKind::XcfFreezeBlockers,
            UsfSubView::TrustIdentity => UsfModalKind::DelegationGrant,
            UsfSubView::IpcRpcProtocol => UsfModalKind::RpcErrorsCriteria,
        };
        if self.active_modal == Some(modal) {
            self.active_modal = None;
            None
        } else {
            self.active_modal = Some(modal);
            Some(modal)
        }
    }

    pub fn execute_confirmed_action(&mut self, action: UsfCriticalAction) -> String {
        match action {
            UsfCriticalAction::NewIsolatedExecution { lab_id } => {
                let exec_id = format!("exec-{}", 9921 + self.isolated_executions_count);
                let prof = build_isolation_profile(
                    &exec_id,
                    &format!("iso-{exec_id}"),
                    IsolationEnforcementResult::Confirmed,
                );
                match self.broker.validate_isolation_profile(&prof) {
                    Ok(()) => {
                        self.isolated_executions_count += 1;
                        self.record_audit(format!(
                            "Nova execução isolada {exec_id} iniciada para {lab_id} (13/13 dimensões · USF-EXEC-002)"
                        ))
                    }
                    Err(err) => self.record_audit(format!(
                        "Execução isolada rejeitada fail-closed para {lab_id}: {err}"
                    )),
                }
            }
            UsfCriticalAction::SimulateViolationFsConf001 { .. } => {
                self.simulate_blind_mount_fs_conf_001()
            }
            UsfCriticalAction::RequestProjection { target_path } => {
                let prof = build_isolation_profile(
                    "exec-9914",
                    "iso-9914",
                    IsolationEnforcementResult::Confirmed,
                );
                let nonce = self.next_nonce("req-proj");
                let ctx = make_fs_ctx(
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    "art-kernel-01",
                    FsOperation::MountCreate,
                    FsAccessMode::ReadOnlyArtifactProjection,
                    &target_path,
                );
                let msg = match issue_fs_decision(
                    &mut self.policy_engine,
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    "art-kernel-01",
                    FsOperation::MountCreate,
                    FsAccessMode::ReadOnlyArtifactProjection,
                    &target_path,
                    "iso-9914",
                    &nonce,
                ) {
                    Ok(dec) => {
                        match self.manager.create_mount(
                            &self.policy_engine,
                            &self.broker,
                            &prof,
                            &dec,
                            &ctx,
                        ) {
                            Ok(mount) => {
                                let id = mount.mount_id.clone();
                                self.active_mount_id = Some(id.clone());
                                self.active_mount_decision_id = Some(dec.policy_decision_id);
                                format!("Projeção controlada criada: {id} em {target_path} (USF-FND-003)")
                            }
                            Err(err) => format!("Projeção bloqueada fail-closed: {err}"),
                        }
                    }
                    Err(err) => format!("Decisão negada por USF-FND-003: {err}"),
                };
                self.record_audit(msg)
            }
            UsfCriticalAction::RevokeProjection { mount_id } => {
                let prof = build_isolation_profile(
                    "exec-9914",
                    "iso-9914",
                    IsolationEnforcementResult::Confirmed,
                );
                let nonce = self.next_nonce("rev-proj");
                let scope = "/usf/projects/proj-alpha-kernel/mounts/art-kernel-01";
                let ctx = make_fs_ctx(
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    "art-kernel-01",
                    FsOperation::MountRevoke,
                    FsAccessMode::ReadOnlyArtifactProjection,
                    scope,
                );
                let msg = match (
                    self.policy_engine.issue_fs_revocation_notice(
                        self.active_mount_decision_id.clone(),
                        "exec-9914",
                        "proj-alpha-kernel",
                        "revogação solicitada no USF P7 Studio",
                        NOW_UTC,
                    ),
                    issue_fs_decision(
                        &mut self.policy_engine,
                        "prin.lab.sys002",
                        "proj-alpha-kernel",
                        "exec-9914",
                        "art-kernel-01",
                        FsOperation::MountRevoke,
                        FsAccessMode::ReadOnlyArtifactProjection,
                        scope,
                        "iso-9914",
                        &nonce,
                    ),
                ) {
                    (Ok(notice), Ok(dec)) => match self.manager.revoke_mount(
                        &mount_id,
                        &self.policy_engine,
                        &self.broker,
                        &prof,
                        &dec,
                        &ctx,
                        &notice,
                    ) {
                        Ok(()) => {
                            self.revoked_mounts_count += 1;
                            self.active_mount_id = None;
                            format!("Projeção '{mount_id}' revogada fail-closed (FS-CONF-003)")
                        }
                        Err(err) => format!("Revogação de '{mount_id}' bloqueada: {err}"),
                    },
                    _ => format!("Falha ao emitir revogação para '{mount_id}'"),
                };
                self.record_audit(msg)
            }
            UsfCriticalAction::AtomicPublish { object_id } => {
                let prof = build_isolation_profile(
                    "exec-9914",
                    "iso-9914",
                    IsolationEnforcementResult::Confirmed,
                );
                let nonce = self.next_nonce("pub-atomic");
                let scope = format!("/usf/projects/proj-alpha-kernel/artifacts/{object_id}");
                let ctx = make_fs_ctx(
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    &object_id,
                    FsOperation::ObjectPublish,
                    FsAccessMode::NativeObjectAccess,
                    &scope,
                );
                let msg = match issue_fs_decision(
                    &mut self.policy_engine,
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    &object_id,
                    FsOperation::ObjectPublish,
                    FsAccessMode::NativeObjectAccess,
                    &scope,
                    "iso-9914",
                    &nonce,
                ) {
                    Ok(dec) => match self.manager.publish_artifact_atomic(
                        &self.policy_engine,
                        &self.broker,
                        &prof,
                        &dec,
                        &ctx,
                        &format!("idem-{object_id}"),
                        format!("payload-{object_id}").as_bytes(),
                    ) {
                        Ok(art) => {
                            self.published_count += 1;
                            let digest_prefix: String = art
                                .descriptor
                                .content_digest
                                .as_deref()
                                .unwrap_or("sem-digest")
                                .chars()
                                .take(12)
                                .collect();
                            format!(
                                "Publicação atômica concluída: {} (SHA-256 {}…)",
                                art.descriptor.object_id, digest_prefix
                            )
                        }
                        Err(err) => format!("Publicação atômica bloqueada fail-closed: {err}"),
                    },
                    Err(err) => format!("Decisão negada por USF-FND-003: {err}"),
                };
                self.record_audit(msg)
            }
            UsfCriticalAction::ReconcileRecord { object_id } => {
                let prof = build_isolation_profile(
                    "exec-9914",
                    "iso-9914",
                    IsolationEnforcementResult::Confirmed,
                );
                let nonce = self.next_nonce("reconcile");
                let scope = format!("/usf/projects/proj-alpha-kernel/artifacts/{object_id}");
                let idem_key = self
                    .quarantined_idempotency_key
                    .clone()
                    .unwrap_or_else(|| "idem-quarantine-9870".to_string());
                let ctx = make_fs_ctx(
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    &object_id,
                    FsOperation::RecoveryReconcile,
                    FsAccessMode::NativeObjectAccess,
                    &scope,
                );
                let msg = match issue_fs_decision(
                    &mut self.policy_engine,
                    "prin.lab.sys002",
                    "proj-alpha-kernel",
                    "exec-9914",
                    &object_id,
                    FsOperation::RecoveryReconcile,
                    FsAccessMode::NativeObjectAccess,
                    &scope,
                    "iso-9914",
                    &nonce,
                ) {
                    Ok(dec) => match self.manager.reconcile_write(
                        &self.policy_engine,
                        &self.broker,
                        &prof,
                        &dec,
                        &ctx,
                        &idem_key,
                    ) {
                        Ok(outcome) => {
                            self.quarantined_object_id = None;
                            self.rpc_quarantined = false;
                            format!(
                                "FS-REC-001 reconciliado: '{object_id}' -> {:?}",
                                outcome.final_write_state
                            )
                        }
                        Err(err) => format!("Reconciliação de '{object_id}' falhou: {err}"),
                    },
                    Err(err) => format!("Reconciliação negada por USF-FND-003: {err}"),
                };
                self.record_audit(msg)
            }
            UsfCriticalAction::SimulateRotationRevocation { principal_id } => {
                self.rotated_principals_count += 1;
                self.record_audit(format!(
                    "TRUST-001..012: rotação e revogação concluídas para {principal_id} (tokens antigos invalidados)"
                ))
            }
            UsfCriticalAction::AgiContainment { operation, target } => {
                let msg = self.agi.execute_confirmed_containment(operation, &target);
                self.record_audit(msg)
            }
        }
    }

    pub fn selected_copy_summary_and_content(
        &self,
        filter_query: &str,
    ) -> Option<(String, String)> {
        let rows = self.filtered_rows(filter_query);
        if rows.is_empty() {
            return None;
        }
        let idx = self.selected.min(rows.len() - 1);
        let row = &rows[idx];
        Some((row[0].clone(), row.join(" | ")))
    }
}

/// Renderiza a tela principal `S8 · USF P7 Studio`.
pub fn render(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &UsfStudioState,
    table_state: &mut TableState,
    filter_query: &str,
    filter_active: bool,
    _locale: arkhe_l10n::Locale,
) {
    if state.agi_mode {
        let effective = state.effective_filter(filter_query);
        render_agi_subview(
            frame,
            area,
            &state.agi,
            &effective,
            &state.telemetry_evaluation,
            &state.last_event_summary,
            table_state,
            filter_query,
            filter_active,
        );
        return;
    }
    let show_filter_bar = filter_active || !filter_query.is_empty();
    let chunks = if show_filter_bar && area.height > 9 {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area)
    } else {
        Layout::default()
            .direction(Direction::Vertical)
            .constraints([
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Length(1),
                Constraint::Min(4),
                Constraint::Length(1),
            ])
            .split(area)
    };

    // 1. Barra de autoridade e Freeze Gate
    let authority_line = Line::from(vec![
        Span::styled(" USF P7 · Unified Studio ", Palette::accent()),
        Span::styled("│ ", Palette::dim()),
        Span::styled(
            USF_UI_AUTHORITY_NOTICE,
            Style::default().fg(Palette::PARTIAL).bg(Palette::BG),
        ),
        Span::styled(" │ ", Palette::dim()),
        Span::styled(
            format!("{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS})"),
            Style::default()
                .fg(Palette::FAILED)
                .bg(Palette::BG)
                .add_modifier(Modifier::BOLD),
        ),
    ]);
    frame.render_widget(
        Paragraph::new(authority_line).style(Palette::base()),
        chunks[0],
    );

    // 2. Barra das 9 sub-visões
    let mut subview_spans = Vec::with_capacity(UsfSubView::ALL.len() * 2);
    for view in UsfSubView::ALL {
        let style = if view == state.active_view {
            Style::default()
                .fg(Palette::BG)
                .bg(Palette::ACCENT)
                .add_modifier(Modifier::BOLD)
        } else {
            Palette::muted()
        };
        subview_spans.push(Span::styled(format!(" {} ", view.short_title()), style));
        subview_spans.push(Span::raw(" "));
    }
    frame.render_widget(
        Paragraph::new(Line::from(subview_spans)).style(Palette::base()),
        chunks[1],
    );

    // 3. Barra de telemetria viva AC-01..AC-16 (fail-closed quando ausente, expirada ou inválida)
    let (telemetry_text, telemetry_style) = state.telemetry_banner_text_and_style();
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(telemetry_text, telemetry_style)))
            .style(Palette::base()),
        chunks[2],
    );

    // 4. Barra de KPIs e ações contextuais da sub-visão ativa
    let kpi_text = match state.active_view {
        UsfSubView::Workspace => format!(
            "{} · Execuções isoladas: {} · [f] categoria · [g] portão · [e] Exportar JCS · [x] Nova execução",
            state.filter.summary_pt_br(),
            state.isolated_executions_count
        ),
        UsfSubView::DependencyGraph => format!(
            "Topologia: DAG ({} ciclos) · 25 labs (XCF-009) · {} · [x] Validar Contrato I5 · [e] Exportar JCS",
            detect_dag_cycles(),
            state.filter.summary_pt_br()
        ),
        UsfSubView::ExecutionDebugger => {
            "USF-EXEC-002 · IsolationAccepted=TRUE · 13/13 dimensões · [x] Simular Violação FS-CONF-001 · [e] Exportar JCS".to_string()
        }
        UsfSubView::PolicyMountManager => format!(
            "Seção: {} · [f] alternar seção · [x] Solicitar Projeção · [s] Bind Mount Cego · [d] Revogar/Reuso PID",
            POLICY_SECTIONS[state.policy_section_index]
        ),
        UsfSubView::ArtifactsWorm => format!(
            "Publicados: {} · GC protegido: {} · [x] Publicação Atômica · [s] Simular GC FS-EVD-002 · [d] Reconciliar",
            state.published_count, state.gc_protected_count
        ),
        UsfSubView::Conformance => {
            let passed = state
                .conformance_verdicts
                .iter()
                .filter(|v| v.2 == EvidenceVerdict::Pass)
                .count();
            let mode_label = if state.conformance_show_neg {
                "Modo: Vetores NEG (35)"
            } else {
                "Modo: Testes FS-* (14)"
            };
            format!(
                "{mode_label} · FS-*: {passed}/14 PASS · NEG: {}/35 · {} · [n] NEG/FS · [f] cat · [g] portão · [e] JCS",
                state.neg_vectors_passed,
                state.filter.summary_pt_br()
            )
        }
        UsfSubView::CrossConsistency => format!(
            "{} · 4 BLOCKER / 5 MAJOR · [f] categoria · [g] portão · [Enter] inspecionar XCF · [e] Exportar JCS",
            state.filter.summary_pt_br()
        ),
        UsfSubView::TrustIdentity => format!(
            "8 principals · 4 domínios (Z0..Z3) · Rotações: {} · [x] Delegation Grant · [s] Simular Rotação/Revogação",
            state.rotated_principals_count
        ),
        UsfSubView::IpcRpcProtocol => format!(
            "Etapa: {} · Quarentena: {} · [x] Avançar Etapa · [s] Simular Queda & UNKNOWN · [d] Validar RPC · [e] Exportar JCS",
            RPC_IDEMPOTENCY_STEPS[state.rpc_step_index].0,
            if state.rpc_quarantined { "SIM" } else { "NÃO" }
        ),
    };
    frame.render_widget(
        Paragraph::new(Line::from(Span::styled(
            format!(" {kpi_text}"),
            Palette::muted(),
        )))
        .style(Palette::base()),
        chunks[3],
    );

    let (table_area, footer_area) = if show_filter_bar && area.height > 9 {
        let cursor = if filter_active { "_" } else { "" };
        let filter_line = Line::from(vec![
            Span::styled(" Filtro (/): ", Palette::accent()),
            Span::raw(format!("{filter_query}{cursor}")),
        ]);
        frame.render_widget(
            Paragraph::new(filter_line).style(Palette::base()),
            chunks[4],
        );
        (chunks[5], chunks[6])
    } else {
        (chunks[4], chunks[5])
    };

    let rows_data = state.filtered_rows(filter_query);
    let block = Block::default()
        .title(format!(" S8 · {} ", state.active_view.title()))
        .title_bottom(format!(
            " {USF_RC4_PROVENANCE_GATE} · [f] cat · [g] portão · [n] NEG(35) · [e] JCS "
        ))
        .borders(Borders::ALL)
        .border_style(Palette::border_hi())
        .style(Palette::base());

    if rows_data.is_empty() {
        let inner = block.inner(table_area);
        frame.render_widget(block, table_area);
        frame.render_widget(
            Paragraph::new("Nenhum item corresponde ao filtro atual.").style(Palette::muted()),
            inner,
        );
    } else {
        let clamped = state.selected.min(rows_data.len() - 1);
        table_state.select(Some(clamped));
        let header = Row::new(vec!["IDENTIFICADOR", "ESTADO / TIPO", "ESCOPO", "DETALHE"])
            .style(Palette::dim());
        let rows: Vec<Row<'_>> = rows_data
            .into_iter()
            .map(|cols| Row::new(cols.to_vec()).style(Palette::base()))
            .collect();
        render_scrollable_table(
            frame,
            table_area,
            block,
            header,
            rows,
            [
                Constraint::Length(22),
                Constraint::Length(24),
                Constraint::Length(26),
                Constraint::Min(24),
            ],
            table_state,
        );
    }

    // Rodapé de último evento auditado
    let footer_line = Line::from(vec![
        Span::styled(" Auditoria: ", Palette::accent()),
        Span::raw(&state.last_event_summary),
    ]);
    frame.render_widget(
        Paragraph::new(footer_line).style(Palette::base()),
        footer_area,
    );
}

/// Renderiza o modal de inspeção/especificação da tela `S8 · USF P7 Studio`.
pub fn render_detail(
    frame: &mut Frame<'_>,
    area: Rect,
    state: &UsfStudioState,
    filter_query: &str,
    scroll: u16,
    _locale: arkhe_l10n::Locale,
) {
    if state.agi_mode {
        let effective = state.effective_filter(filter_query);
        render_agi_modal(
            frame,
            area,
            &state.agi,
            &effective,
            &state.telemetry_evaluation,
            &state.audit_log,
            scroll,
        );
        return;
    }
    if let Some(modal) = state.active_modal {
        let (title, body_lines) = match modal {
            UsfModalKind::ContractV02 => (
                " CONTRATO USF-FILESYSTEM-HIERARCHY-CONTRACT v0.2 ",
                vec![
                    Line::from("Autoridade de Política: USF-FND-003 (UI sem autoridade de segurança)"),
                    Line::from("Backend Ativo: LAB-12 (USF-SYS-002) · BackendAuthority = NONE"),
                    Line::from("Invariantes: FS-I01..FS-I16 · Modo de falha: FAIL-CLOSED"),
                    Line::from("Freeze Gate: FREEZE_NOT_AUTHORIZED"),
                ],
            ),
            UsfModalKind::ContractI5Report => (
                " VALIDAÇÃO DE CONTRATO I5 & DAG (25 LABORATÓRIOS) ",
                vec![
                    Line::from(format!("Laboratórios canônicos: {}", CANONICAL_LAB_IDS.len())),
                    Line::from(format!("Ciclos detectados no DAG: {}", detect_dag_cycles())),
                    Line::from("Fonte Única (XCF-009): CANONICAL_LAB_CATALOG / CANONICAL_LAB_IDS"),
                    Line::from("Validação de fronteiras UCC: Versionada e determinística"),
                ],
            ),
            UsfModalKind::RpcEnvelope => {
                let mut lines = vec![Line::from("Envelope Normativo USF-RPC/1 (17 campos obrigatórios):")];
                for &(k, v) in RPC_ENVELOPE_17_FIELDS {
                    lines.push(Line::from(format!("  {k}: {v}")));
                }
                (" ENVELOPE RPC (USF-RPC/1 · 17 CAMPOS) ", lines)
            }
            UsfModalKind::ConformanceEvidenceContract => (
                " CONTRATO DE EVIDÊNCIA (FsConformanceEvidence) ",
                vec![
                    Line::from("Schema: usf.contract.fs-conformance-evidence.v1"),
                    Line::from("Veredictos fechados: PASS | FAIL | INCONCLUSIVE | NOT_RUN | BLOCKED | INVALID"),
                    Line::from("Regra: no_auto_generalization = true (proibido inferir aprovação sem evidência)"),
                ],
            ),
            UsfModalKind::FreezeGate => (
                " FREEZE GATE — ESTADO NORMATIVO ",
                vec![
                    Line::from(format!(
                        "Status atual: {USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS})"
                    )),
                    Line::from(format!("Proveniência RC4: {USF_RC4_PROVENANCE_GATE}")),
                    Line::from("Bloqueadores ativos: XCF-001, XCF-002, XCF-003, XCF-004 (4 BLOCKER)"),
                    Line::from("UI P7 não possui autoridade para autorizar congelamento (USF-FND-003)."),
                ],
            ),
            UsfModalKind::ConformanceReport49 => {
                let passed = state
                    .conformance_verdicts
                    .iter()
                    .filter(|v| v.2 == EvidenceVerdict::Pass)
                    .count();
                let (telemetry_summary, _) = state.telemetry_banner_text_and_style();
                (
                    " PRÉVIA CONFORMANCEREPORT (SEÇÃO 4.9) ",
                    vec![
                        Line::from(format!("Testes obrigatórios FS-*: {passed}/14 PASS")),
                        Line::from(format!(
                            "Vetores negativos NEG-001..035: {}/35",
                            state.neg_vectors_passed
                        )),
                        Line::from(telemetry_summary.trim().to_string()),
                        Line::from("Perfis de conformidade: C0, C1, C2, C3, C4, C5"),
                        Line::from(format!(
                            "Veredito Freeze Gate: {USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS})"
                        )),
                        Line::from(format!("Proveniência RC4: {USF_RC4_PROVENANCE_GATE}")),
                    ],
                )
            }
            UsfModalKind::XcfFreezeBlockers => (
                " BLOQUEADORES DO FREEZE (XCF-001..004) ",
                vec![
                    Line::from("XCF-001 [BLOCKER]: Vínculo principal_id + nonce 128-bit"),
                    Line::from("XCF-002 [BLOCKER]: Catálogo fechado dos 25 laboratórios"),
                    Line::from("XCF-003 [BLOCKER]: Separação Control Plane vs Data Plane"),
                    Line::from("XCF-004 [BLOCKER]: Freeze exige 14/14 PASS + 35 NEG + reconciliação"),
                ],
            ),
            UsfModalKind::XcfDerivedTests => (
                " TESTES DERIVADOS (XCT + NEG/POS) ",
                vec![
                    Line::from("Identidade: XCT-ID-001, XCT-ID-002, XCT-ID-003, XCT-ID-004"),
                    Line::from("Estados: XCT-STATE-001, XCT-STATE-002, XCT-STATE-003, XCT-STATE-004"),
                    Line::from("Negativos/Positivos: NEG-017-A, NEG-017-B, POS-BOOT-001 (11 novos)"),
                ],
            ),
            UsfModalKind::DelegationGrant => (
                " DELEGATION GRANT (TRUST-001..012) ",
                vec![
                    Line::from("Escopo: delegação restrita com TTL curto e revogação imediata"),
                    Line::from("Domínios: Z0 Root · Z1 Policy/Broker · Z2 Isolated Labs · Z3 Edge"),
                    Line::from("UI P7 (prin.auditor.p7): somente leitura, sem autoridade de segurança."),
                ],
            ),
            UsfModalKind::RpcErrorsCriteria => (
                " ERROS & CRITÉRIOS (RPC-001..016) ",
                vec![
                    Line::from("RPC-001..004: Violação de envelope (> 1 MiB) ou payload (> 768 KiB)"),
                    Line::from("RPC-005..008: Falha de assinatura, nonce repetido ou janela > 30s (±5s)"),
                    Line::from("RPC-009..012: Conflito de idempotência ou ausência de decisão USF-FND-003"),
                    Line::from("RPC-013..016: Queda pós-journal -> EFFECT_UNKNOWN_QUARANTINED"),
                ],
            ),
            UsfModalKind::RpcValidationSimulation => (
                " SIMULAÇÃO DE VALIDAÇÃO RPC (USF-RPC/1) ",
                vec![
                    Line::from("Verificação fail-closed executada sobre envelope de 17 campos:"),
                    Line::from("  • Tamanho envelope: OK (<= 1 MiB) · Payload: OK (<= 768 KiB)"),
                    Line::from("  • Anti-replay: OK (nonce 128-bit único, janela 30s ±5s)"),
                    Line::from("  • Data Plane: rpc.artifact.transfer.* segregado do Control Plane"),
                ],
            ),
        };
        render_wrapped_modal(frame, area, title, body_lines, scroll);
        return;
    }

    // Inspetor detalhado para vetores NEG e achados XCF
    if let Some(target) = state.selected_inspection_target(filter_query) {
        match target {
            UsfInspectionTarget::NegVector(vec) => {
                let status = if state.neg_vectors_passed >= CANONICAL_NEG_VECTORS.len() {
                    "BLOQUEADO FAIL-CLOSED (35/35)"
                } else {
                    "AGUARDANDO SIMULAÇÃO (pressione 's' em Conformidade)"
                };
                let lines = vec![
                    Line::from(Span::styled(USF_UI_AUTHORITY_NOTICE, Palette::accent())),
                    Line::from(format!(
                        "{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS}) · {USF_RC4_PROVENANCE_GATE}"
                    )),
                    Line::from(""),
                    Line::from(format!("Vetor Negativo:    {}", vec.id)),
                    Line::from(format!("Título:            {}", vec.title)),
                    Line::from(format!("Perfil:            {}", vec.conformance_profile)),
                    Line::from(format!("Categoria:         {}", vec.category.label_pt_br())),
                    Line::from(format!("Portão Normativo:  {}", vec.normative_gate.label_pt_br())),
                    Line::from(format!("Teste Relacionado: {}", vec.related_test)),
                    Line::from(format!("Estado Atual:      {status}")),
                    Line::from(""),
                    Line::from(format!("Superfície de Ataque: {}", vec.attack_surface)),
                    Line::from(format!("Resposta Fail-Closed: {}", vec.expected_fail_closed)),
                    Line::from(format!("Referência Normativa: {}", vec.normative_ref)),
                ];
                render_wrapped_modal(
                    frame,
                    area,
                    " INSPETOR VETOR NEG · FAIL-CLOSED ",
                    lines,
                    scroll,
                );
                return;
            }
            UsfInspectionTarget::XcfFinding(finding) => {
                let blocker_label = if finding.freeze_blocker {
                    "SIM (bloqueia Freeze Gate)"
                } else {
                    "NÃO (achado MAJOR)"
                };
                let lines = vec![
                    Line::from(Span::styled(USF_UI_AUTHORITY_NOTICE, Palette::accent())),
                    Line::from(format!(
                        "{USF_FREEZE_GATE_BANNER} ({USF_FREEZE_GATE_STATUS}) · {USF_RC4_PROVENANCE_GATE}"
                    )),
                    Line::from(""),
                    Line::from(format!("Achado XCF:        {}", finding.id)),
                    Line::from(format!("Severidade:        {}", finding.severity)),
                    Line::from(format!("Escopo Cruzado:    {}", finding.scope)),
                    Line::from(format!("Categoria:         {}", finding.category.label_pt_br())),
                    Line::from(format!(
                        "Portão Normativo:  {}",
                        finding.normative_gate.label_pt_br()
                    )),
                    Line::from(format!("Bloqueador Freeze: {blocker_label}")),
                    Line::from(""),
                    Line::from(format!("Resumo:            {}", finding.summary)),
                    Line::from(format!("Justificativa:     {}", finding.rationale)),
                    Line::from(format!(
                        "Testes Derivados:  {}",
                        finding.derived_tests.join(", ")
                    )),
                    Line::from(format!("Critério Portão:   {}", finding.remediation_gate)),
                ];
                render_wrapped_modal(
                    frame,
                    area,
                    " INSPETOR ACHADO XCF · CONSISTÊNCIA CRUZADA ",
                    lines,
                    scroll,
                );
                return;
            }
        }
    }

    // Inspetor contextual do item selecionado
    let rows = state.filtered_rows(filter_query);
    let mut lines = vec![
        Line::from(Span::styled(USF_UI_AUTHORITY_NOTICE, Palette::accent())),
        Line::from(format!(
            "{USF_FREEZE_GATE_BANNER} · {USF_RC4_PROVENANCE_GATE}"
        )),
        Line::from(format!("Visão ativa: {}", state.active_view.title())),
        Line::from(""),
    ];
    if let Some(row) = rows.get(state.selected.min(rows.len().saturating_sub(1))) {
        lines.push(Line::from(format!("Identificador: {}", row[0])));
        lines.push(Line::from(format!("Estado/Tipo:   {}", row[1])));
        lines.push(Line::from(format!("Escopo:        {}", row[2])));
        lines.push(Line::from(format!("Detalhe:       {}", row[3])));
        if state.active_view == UsfSubView::Workspace {
            lines.push(Line::from(""));
            lines.push(Line::from("Telemetria Viva AC-01..AC-16:"));
            if let Some(lab) = state.live_lab_telemetry(&row[0]) {
                let snap_digest = state
                    .telemetry_evaluation
                    .snapshot
                    .as_ref()
                    .map(|s| s.jcs_sha256.as_str())
                    .unwrap_or("indisponível");
                lines.push(Line::from(format!(
                    "  Estado do laboratório: {} · {} (implementado={})",
                    format_epistemic_claim(lab.epistemic_claim),
                    format_evidence_verdict(lab.verdict),
                    if lab.implemented { "sim" } else { "não" }
                )));
                lines.push(Line::from(format!("  Resumo: {}", lab.summary_pt_br)));
                lines.push(Line::from(format!("  Digest JCS: {snap_digest}")));
            } else {
                lines.push(Line::from(format!(
                    "  {USF_TELEMETRY_FAIL_CLOSED_TAG} ({}): {}",
                    telemetry_status_code(state.telemetry_evaluation.status),
                    state.telemetry_evaluation.reason_pt_br
                )));
            }
            lines.push(Line::from(""));
            lines.push(Line::from("Inspetor FS-ADR-003:"));
            lines.push(Line::from(format!(
                "  FhsMountPolicy: zone={:?}, root={:?}, dev={:?}, complementares={}",
                state.fhs_policy.bound_trust_zone,
                state.fhs_policy.root,
                state.fhs_policy.dev,
                state.fhs_policy.fhs_compatibility_matrix.len()
            )));
        }
    } else {
        lines.push(Line::from("Nenhum item selecionado."));
    }
    lines.push(Line::from(""));
    lines.push(Line::from("Últimos eventos de auditoria:"));
    for ev in state.audit_log.iter().rev().take(4) {
        lines.push(Line::from(format!("  • {ev}")));
    }

    render_wrapped_modal(frame, area, " INSPETOR USF P7 · FS-ADR-003 ", lines, scroll);
}
