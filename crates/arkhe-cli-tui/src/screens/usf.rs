//! Tela `S8 · USF P7 Studio` — Contratos de interface e assinaturas canônicas.
//!
//! Integra as 9 visões do **USF P7 · Unified Studio** com os contratos canônicos
//! de `crates/arkhe-usf` (`CANONICAL_LAB_IDS`, `CANONICAL_LAB_CATALOG`,
//! `FhsMountPolicy`, `EvidenceVerdict`, `FilesystemPolicyMountManager`), mantendo
//! estritamente `Sem autoridade de segurança` (decisões atribuídas a `USF-FND-003`
//! e `Freeze Gate: NOT_AUTHORIZED`).

use arkhe_usf::contracts::{EvidenceVerdict, FhsMountPolicy, TrustZone};
use arkhe_usf::fs_hierarchy::FilesystemPolicyMountManager;
use arkhe_usf::governance::{ExecutionBroker, PolicyEngine};
use ratatui::layout::Rect;
use ratatui::widgets::TableState;
use ratatui::Frame;

/// Aviso normativo permanente de ausência de autoridade de segurança na UI.
pub const USF_UI_AUTHORITY_NOTICE: &str =
    "Sem autoridade de segurança · Decisões atribuídas a USF-FND-003";

/// Estado normativo permanente do Freeze Gate nesta fase.
pub const USF_FREEZE_GATE_STATUS: &str = "FREEZE_NOT_AUTHORIZED";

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
    NewIsolatedExecution { lab_id: String },
    SimulateViolationFsConf001 { execution_id: String },
    RequestProjection { target_path: String },
    RevokeProjection { mount_id: String },
    AtomicPublish { object_id: String },
    ReconcileRecord { object_id: String },
    SimulateRotationRevocation { principal_id: String },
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

/// Estado canônico da tela `S8 · USF P7 Studio`.
#[derive(Debug)]
pub struct UsfStudioState {
    pub active_view: UsfSubView,
    pub selected: usize,
    pub active_modal: Option<UsfModalKind>,
    pub family_filter_index: usize,
    pub xcf_filter_index: usize,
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
}

impl Default for UsfStudioState {
    fn default() -> Self {
        Self::new()
    }
}

impl UsfStudioState {
    pub fn new() -> Self {
        Self {
            active_view: UsfSubView::Workspace,
            selected: 0,
            active_modal: None,
            family_filter_index: 0,
            xcf_filter_index: 0,
            policy_section_index: 0,
            manager: FilesystemPolicyMountManager::new("mgr-usf-p7-tui", "secret-mgr-usf-p7-tui"),
            policy_engine: PolicyEngine::new(),
            broker: ExecutionBroker::new("broker-usf-p7-tui", "secret-broker-usf-p7-tui"),
            fhs_policy: FhsMountPolicy::strict_for_zone(TrustZone::Z2)
                .with_default_complementary_matrix(),
            conformance_verdicts: Vec::new(),
            neg_vectors_passed: 0,
            rpc_step_index: 0,
            rpc_quarantined: false,
            last_event_summary: USF_UI_AUTHORITY_NOTICE.to_string(),
            audit_log: Vec::new(),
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
        }
    }

    pub fn next_view(&mut self) {
        self.active_view = self.active_view.next();
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn prev_view(&mut self) {
        self.active_view = self.active_view.prev();
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn set_view(&mut self, view: UsfSubView) {
        self.active_view = view;
        self.selected = 0;
        self.active_modal = None;
    }

    pub fn current_item_count(&self, _filter_query: &str) -> usize {
        arkhe_usf::CANONICAL_LAB_IDS.len()
    }

    pub fn clamp_selection(&mut self, filter_query: &str) {
        let len = self.current_item_count(filter_query);
        self.selected = if len == 0 {
            0
        } else {
            self.selected.min(len - 1)
        };
    }

    pub fn scroll_down(&mut self, filter_query: &str) {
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
        self.selected = self.selected.saturating_sub(1);
    }

    pub fn cycle_filter(&mut self) -> String {
        self.selected = 0;
        "Filtro atualizado".to_string()
    }

    pub fn trigger_primary_action(&mut self) -> UsfActionOutcome {
        UsfActionOutcome::Notice(self.last_event_summary.clone())
    }

    pub fn trigger_secondary_action(&mut self) -> UsfActionOutcome {
        UsfActionOutcome::Notice(self.last_event_summary.clone())
    }

    pub fn trigger_tertiary_action(&mut self) -> UsfActionOutcome {
        UsfActionOutcome::Notice(self.last_event_summary.clone())
    }

    pub fn toggle_spec_modal(&mut self) -> Option<UsfModalKind> {
        None
    }

    pub fn execute_confirmed_action(&mut self, _action: UsfCriticalAction) -> String {
        self.last_event_summary.clone()
    }

    pub fn selected_copy_summary_and_content(
        &self,
        _filter_query: &str,
    ) -> Option<(String, String)> {
        None
    }
}

/// Renderiza a tela principal `S8 · USF P7 Studio`.
pub fn render(
    _frame: &mut Frame<'_>,
    _area: Rect,
    _state: &UsfStudioState,
    _table_state: &mut TableState,
    _filter_query: &str,
    _filter_active: bool,
    _locale: arkhe_l10n::Locale,
) {
}

/// Renderiza o modal de inspeção/detalhe da tela `S8 · USF P7 Studio`.
pub fn render_detail(
    _frame: &mut Frame<'_>,
    _area: Rect,
    _state: &UsfStudioState,
    _filter_query: &str,
    _scroll: u16,
    _locale: arkhe_l10n::Locale,
) {
}
