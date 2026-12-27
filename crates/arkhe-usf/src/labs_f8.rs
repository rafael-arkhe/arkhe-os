//! Fase F8 — Bloco `F8` (`15 -> 20/25` laboratórios: `LAB-09`, `LAB-10` + `USF-I10`,
//! `LAB-11`, `LAB-23` e `LAB-25`).
//!
//! Declara contratos fechados (`#[serde(deny_unknown_fields)]`), `UCC`, `LabManifest`,
//! `FhsMountPolicy` e assinaturas públicas *fail-closed* para:
//! 1. **`LAB-09` (Blockchain — `Lab09Blockchain`)**: cadeia determinística `SHA-256`
//!    + árvore de Merkle com verificação *fail-closed* de adulteração e limites de bloco.
//! 2. **`LAB-10` (Encryption Algorithm — `Lab10EducationalCipher`)**: primitiva
//!    criptográfica estritamente educacional (`production_crypto_allowed: false`,
//!    bloqueio *fail-closed* `USF-I10` em `ExecutionScope::Production`).
//! 3. **`LAB-11` (CPU Emulator — `Lab11CpuEmulator`)**: emulador determinístico de
//!    registradores/ISA com orçamento de ciclos e proteção de memória de *guest*.
//! 4. **`LAB-23` (Scheduler — `Lab23Scheduler`)**: escalonador determinístico
//!    (`FIFO`, `RoundRobin`, prioridade com *aging* anti-starvation).
//! 5. **`LAB-25` (Hypervisor — `Lab25Hypervisor`)**: isolamento determinístico de
//!    vCPUs e tabelas de páginas de *guest* (EPT/NPT simulado), *trapping* *fail-closed*
//!    de instruções privilegiadas e `FhsMountPolicy` estrito (`/root: DENY`,
//!    `/boot: RO_DIGEST_VERIFIED`, `/dev: ALLOWLIST_MINIMAL`).

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_digest;
use crate::contracts::{
    ArtifactContract, BootMountMode, DevMountMode, EpistemicClaim, EtcMountMode, EvidenceContract,
    EvidenceScope, EvidenceVerdict, ExecutionScope, FhsMountPolicy, HomeMountMode, LabManifest,
    OptMountMode, Plane, PortContract, PortDirection, RootMountMode, RuntimeCycleSpec,
    TmpMountMode, TransportBinding, TrustZone, UniversalComponentContract, UsfError, VarMountMode,
    FHS_DEV_MINIMAL_ALLOWLIST, SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::store::ArtifactStore;

pub const PORT_TYPE_BLOCKCHAIN_RECEIPT_V1: &str = "usf.f8.blockchain_receipt.v1";
pub const PORT_TYPE_EDUCATIONAL_CIPHER_RECEIPT_V1: &str = "usf.f8.educational_cipher_receipt.v1";
pub const PORT_TYPE_CPU_EMULATOR_RECEIPT_V1: &str = "usf.f8.cpu_emulator_receipt.v1";
pub const PORT_TYPE_SCHEDULER_RECEIPT_V1: &str = "usf.f8.scheduler_receipt.v1";
pub const PORT_TYPE_HYPERVISOR_RECEIPT_V1: &str = "usf.f8.hypervisor_receipt.v1";

pub const LAB10_EDUCATIONAL_ALGORITHM_ID: &str = "usf.lab10.edu-feistel-ctr.v1";

pub fn blockchain_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f8.blockchain_receipt.v1")
}

pub fn educational_cipher_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f8.educational_cipher_receipt.v1")
}

pub fn cpu_emulator_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f8.cpu_emulator_receipt.v1")
}

pub fn scheduler_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f8.scheduler_receipt.v1")
}

pub fn hypervisor_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f8.hypervisor_receipt.v1")
}

pub fn build_f8_evidence(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id,
        subject_artifact_digest: subject_digest.clone(),
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: "usf-f8-deterministic-sandbox".to_string(),
            constraints: vec!["fail-closed".to_string(), "no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: check_id.to_string(),
        artifact_refs: vec![subject_digest],
        no_auto_generalization: true,
        observed_at_utc: observed_at_utc.to_string(),
    };
    evc.validate()?;
    Ok(evc)
}

fn unimplemented_f8_stub(op: &str) -> UsfError {
    UsfError::ExecutionFailed {
        detail: format!("contrato F8 '{op}' declarado; implementação pendente no commit 2"),
    }
}

// ============================================================================
// 1. LAB-09 (F8 / P4) — Blockchain Determinística SHA-256 + Árvore de Merkle
// ============================================================================

/// Configuração explícita e limitada da cadeia de blocos determinística (`LAB-09`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockchainConfig {
    pub max_block_txs: usize,
    pub max_block_bytes: usize,
    pub max_tx_payload_bytes: usize,
    pub max_chain_height: usize,
}

impl Default for BlockchainConfig {
    fn default() -> Self {
        Self {
            max_block_txs: 64,
            max_block_bytes: 16_384,
            max_tx_payload_bytes: 1_024,
            max_chain_height: 1_024,
        }
    }
}

/// Transação fechada incluída em um bloco do `LAB-09`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockchainTx {
    pub tx_id: String,
    pub sender: String,
    pub recipient: String,
    pub amount: u64,
    pub nonce: u64,
    pub payload: String,
}

/// Bloco fechado encadeado por `SHA-256` e raiz de Merkle (`LAB-09`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub height: u64,
    pub prev_hash: String,
    pub merkle_root: String,
    pub transactions: Vec<BlockchainTx>,
    pub timestamp_utc: String,
    pub block_hash: String,
}

/// Recibo determinístico fechado da verificação de integridade do `LAB-09`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BlockchainReceipt {
    pub chain_height: u64,
    pub total_transactions: usize,
    pub genesis_hash: String,
    pub tip_hash: String,
    pub tip_merkle_root: String,
    pub integrity_verified: bool,
}

/// Laboratório `LAB-09`: cadeia de blocos determinística com Merkle e verificação *fail-closed*.
#[derive(Debug, Clone)]
pub struct Lab09Blockchain {
    _config: BlockchainConfig,
    blocks: Vec<Block>,
}

impl Lab09Blockchain {
    pub const LAB_ID: &'static str = "LAB-09";
    pub const COMPONENT_ID: &'static str = "usf.lab09.blockchain";

    pub fn new(_config: BlockchainConfig, _genesis_timestamp_utc: &str) -> Result<Self, UsfError> {
        Err(unimplemented_f8_stub("Lab09Blockchain::new"))
    }

    pub fn compute_merkle_root(_transactions: &[BlockchainTx]) -> Result<String, UsfError> {
        Err(unimplemented_f8_stub(
            "Lab09Blockchain::compute_merkle_root",
        ))
    }

    pub fn append_block(
        &mut self,
        _transactions: Vec<BlockchainTx>,
        _timestamp_utc: &str,
    ) -> Result<Block, UsfError> {
        Err(unimplemented_f8_stub("Lab09Blockchain::append_block"))
    }

    pub fn verify_chain(_blocks: &[Block], _config: BlockchainConfig) -> Result<(), UsfError> {
        Err(unimplemented_f8_stub("Lab09Blockchain::verify_chain"))
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn snapshot_to_store(
        &self,
        _store: &mut ArtifactStore,
        _artifact_id: &str,
        _created_at_utc: &str,
    ) -> Result<(BlockchainReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Err(unimplemented_f8_stub("Lab09Blockchain::snapshot_to_store"))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P4,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "blockchain_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_BLOCKCHAIN_RECEIPT_V1.to_string(),
                schema_ref: blockchain_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["chain.append".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic SHA-256 Merkle Blockchain".to_string(),
            plane: Plane::P4,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 2. LAB-10 (F8 / P5) — Encryption Algorithm Estritamente Educacional (USF-I10)
// ============================================================================

/// Configuração explícita da cifra estritamente educacional (`LAB-10`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EducationalCipherConfig {
    pub rounds: u8,
    pub max_plaintext_bytes: usize,
    pub key_min_bytes: usize,
    pub nonce_bytes: usize,
}

impl Default for EducationalCipherConfig {
    fn default() -> Self {
        Self {
            rounds: 4,
            max_plaintext_bytes: 4_096,
            key_min_bytes: 16,
            nonce_bytes: 12,
        }
    }
}

/// Envelope cifrado fechado do `LAB-10` (uso estritamente educacional, bloqueado em produção).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EducationalCipherEnvelope {
    pub algorithm_id: String,
    pub educational_only: bool,
    pub rounds: u8,
    pub nonce_hex: String,
    pub ciphertext_hex: String,
    pub mac_sha256: String,
}

/// Recibo determinístico fechado da execução educacional do `LAB-10`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct EducationalCipherReceipt {
    pub algorithm_id: String,
    pub educational_only: bool,
    pub production_crypto_allowed: bool,
    pub rounds: u8,
    pub plaintext_len: usize,
    pub ciphertext_len: usize,
    pub ciphertext_digest: String,
    pub roundtrip_verified: bool,
}

/// Laboratório `LAB-10`: primitiva criptográfica estritamente educacional sob bloqueio `USF-I10`.
#[derive(Debug, Clone)]
pub struct Lab10EducationalCipher {
    _config: EducationalCipherConfig,
}

impl Lab10EducationalCipher {
    pub const LAB_ID: &'static str = "LAB-10";
    pub const COMPONENT_ID: &'static str = "usf.lab10.educational-cipher";

    pub fn new(_config: EducationalCipherConfig) -> Result<Self, UsfError> {
        Err(unimplemented_f8_stub("Lab10EducationalCipher::new"))
    }

    pub fn encrypt(
        &self,
        _scope: ExecutionScope,
        _key: &[u8],
        _nonce: &[u8],
        _plaintext: &[u8],
    ) -> Result<EducationalCipherEnvelope, UsfError> {
        Err(unimplemented_f8_stub("Lab10EducationalCipher::encrypt"))
    }

    pub fn decrypt(
        &self,
        _scope: ExecutionScope,
        _key: &[u8],
        _envelope: &EducationalCipherEnvelope,
    ) -> Result<Vec<u8>, UsfError> {
        Err(unimplemented_f8_stub("Lab10EducationalCipher::decrypt"))
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_to_store(
        &self,
        _scope: ExecutionScope,
        _key: &[u8],
        _nonce: &[u8],
        _plaintext: &[u8],
        _store: &mut ArtifactStore,
        _artifact_id: &str,
        _created_at_utc: &str,
    ) -> Result<(EducationalCipherReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Err(unimplemented_f8_stub(
            "Lab10EducationalCipher::execute_to_store",
        ))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P5,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "educational_cipher_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_EDUCATIONAL_CIPHER_RECEIPT_V1.to_string(),
                schema_ref: educational_cipher_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec![
                "crypto.educational".to_string(),
                "artifact.write".to_string(),
            ],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    /// Manifesto canônico do `LAB-10` declarando explicitamente `production_crypto_allowed: false` (`USF-I10`).
    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Educational Encryption Algorithm (USF-I10 Guarded)".to_string(),
            plane: Plane::P5,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 3. LAB-11 (F8 / P3) — CPU Emulator Determinístico
// ============================================================================

/// Configuração explícita de orçamento de ciclos e memória de *guest* (`LAB-11`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuEmulatorConfig {
    pub memory_size: usize,
    pub max_cycles: u64,
    pub max_program_len: usize,
}

impl Default for CpuEmulatorConfig {
    fn default() -> Self {
        Self {
            memory_size: 1_024,
            max_cycles: 256,
            max_program_len: 256,
        }
    }
}

/// Instrução da ISA determinística de 8 registradores (`R0..R7`) do `LAB-11`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum CpuInstruction {
    Nop,
    LoadImm { rd: u8, imm: u64 },
    Add { rd: u8, rs: u8 },
    Sub { rd: u8, rs: u8 },
    LoadMem { rd: u8, addr_reg: u8 },
    StoreMem { rs: u8, addr_reg: u8 },
    Jmp { target: usize },
    Jz { target: usize },
    Halt,
}

/// Recibo determinístico fechado da execução do emulador de CPU (`LAB-11`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CpuEmulatorReceipt {
    pub cycles_executed: u64,
    pub max_cycles: u64,
    pub pc: usize,
    pub halted: bool,
    pub registers: [u64; 8],
    pub memory_size: usize,
    pub memory_digest: String,
    pub state_digest: String,
}

/// Laboratório `LAB-11`: emulador determinístico de registradores/ISA com proteção de memória.
#[derive(Debug, Clone)]
pub struct Lab11CpuEmulator {
    _config: CpuEmulatorConfig,
    registers: [u64; 8],
}

impl Lab11CpuEmulator {
    pub const LAB_ID: &'static str = "LAB-11";
    pub const COMPONENT_ID: &'static str = "usf.lab11.cpu-emulator";

    pub fn new(_config: CpuEmulatorConfig) -> Result<Self, UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::new"))
    }

    pub fn decode_bytecode(_bytecode: &[u8]) -> Result<Vec<CpuInstruction>, UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::decode_bytecode"))
    }

    pub fn load_and_run(&mut self, _program: &[CpuInstruction]) -> Result<u64, UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::load_and_run"))
    }

    pub fn run_bytecode(&mut self, _bytecode: &[u8]) -> Result<u64, UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::run_bytecode"))
    }

    pub fn registers(&self) -> &[u64; 8] {
        &self.registers
    }

    pub fn read_guest_u64(&self, _addr: usize) -> Result<u64, UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::read_guest_u64"))
    }

    pub fn snapshot_to_store(
        &self,
        _store: &mut ArtifactStore,
        _artifact_id: &str,
        _created_at_utc: &str,
    ) -> Result<(CpuEmulatorReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Err(unimplemented_f8_stub("Lab11CpuEmulator::snapshot_to_store"))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P3,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "cpu_emulator_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_CPU_EMULATOR_RECEIPT_V1.to_string(),
                schema_ref: cpu_emulator_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["cpu.emulate".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Register/ISA CPU Emulator".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 4. LAB-23 (F8 / P3) — Scheduler Determinístico (FIFO / RR / Priority+Aging)
// ============================================================================

/// Política determinística de escalonamento (`LAB-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum SchedulerPolicy {
    Fifo,
    RoundRobin,
    PriorityWithAging,
}

/// Configuração explícita com limites de *quantum*, fila e *aging* (`LAB-23`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerConfig {
    pub policy: SchedulerPolicy,
    pub quantum_ticks: u64,
    pub max_quantum_ticks: u64,
    pub max_queue_len: usize,
    pub aging_threshold_ticks: u64,
    pub max_total_ticks: u64,
}

impl Default for SchedulerConfig {
    fn default() -> Self {
        Self {
            policy: SchedulerPolicy::PriorityWithAging,
            quantum_ticks: 2,
            max_quantum_ticks: 64,
            max_queue_len: 64,
            aging_threshold_ticks: 3,
            max_total_ticks: 10_000,
        }
    }
}

/// Especificação fechada de tarefa submetida ao escalonador (`LAB-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ScheduledTaskSpec {
    pub task_id: String,
    pub arrival_tick: u64,
    pub burst_ticks: u64,
    pub base_priority: u8,
}

/// Métricas determinísticas de execução de uma tarefa (`LAB-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct TaskScheduleMetrics {
    pub task_id: String,
    pub arrival_tick: u64,
    pub start_tick: u64,
    pub finish_tick: u64,
    pub response_latency_ticks: u64,
    pub turnaround_ticks: u64,
    pub wait_ticks: u64,
    pub aging_promotions: u64,
}

/// Recibo determinístico fechado da simulação de escalonamento (`LAB-23`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SchedulerReceipt {
    pub policy: SchedulerPolicy,
    pub quantum_ticks: u64,
    pub completed_tasks: usize,
    pub total_ticks: u64,
    pub max_wait_ticks: u64,
    pub avg_turnaround_millis: u64,
    pub starvation_prevented: bool,
    pub dispatch_order: Vec<String>,
    pub metrics: Vec<TaskScheduleMetrics>,
    pub schedule_digest: String,
}

/// Laboratório `LAB-23`: escalonador determinístico com *aging* anti-starvation.
#[derive(Debug, Clone)]
pub struct Lab23Scheduler {
    _config: SchedulerConfig,
}

impl Lab23Scheduler {
    pub const LAB_ID: &'static str = "LAB-23";
    pub const COMPONENT_ID: &'static str = "usf.lab23.scheduler";

    pub fn new(_config: SchedulerConfig) -> Result<Self, UsfError> {
        Err(unimplemented_f8_stub("Lab23Scheduler::new"))
    }

    pub fn enqueue_task(&mut self, _task: ScheduledTaskSpec) -> Result<(), UsfError> {
        Err(unimplemented_f8_stub("Lab23Scheduler::enqueue_task"))
    }

    pub fn run_to_completion(&mut self) -> Result<SchedulerReceipt, UsfError> {
        Err(unimplemented_f8_stub("Lab23Scheduler::run_to_completion"))
    }

    pub fn snapshot_to_store(
        &mut self,
        _store: &mut ArtifactStore,
        _artifact_id: &str,
        _created_at_utc: &str,
    ) -> Result<(SchedulerReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Err(unimplemented_f8_stub("Lab23Scheduler::snapshot_to_store"))
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P3,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "scheduler_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_SCHEDULER_RECEIPT_V1.to_string(),
                schema_ref: scheduler_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["scheduler.run".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Anti-Starvation Scheduler".to_string(),
            plane: Plane::P3,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}

// ============================================================================
// 5. LAB-25 (F8 / P2) — Hypervisor Determinístico (vCPUs, EPT/NPT e FHS)
// ============================================================================

/// Configuração explícita do hypervisor determinístico (`LAB-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HypervisorConfig {
    pub max_vcpus: usize,
    pub page_size_bytes: u64,
    pub max_guest_pages_per_vcpu: usize,
    pub max_host_frames: usize,
}

impl Default for HypervisorConfig {
    fn default() -> Self {
        Self {
            max_vcpus: 4,
            page_size_bytes: 4_096,
            max_guest_pages_per_vcpu: 64,
            max_host_frames: 256,
        }
    }
}

/// Permissões fechadas de uma entrada EPT/NPT de tabela de páginas de *guest* (`LAB-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GuestPagePerms {
    pub read: bool,
    pub write: bool,
    pub execute: bool,
}

/// Tipo de acesso de memória de *guest* verificado contra a EPT/NPT (`LAB-25`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GuestAccessKind {
    Read,
    Write,
    Execute,
}

/// Instrução submetida a uma vCPU no `LAB-25`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum GuestInstruction {
    Compute {
        ticks: u64,
    },
    GuestMemAccess {
        guest_addr: u64,
        access: GuestAccessKind,
    },
    Privileged {
        opcode: String,
    },
}

/// Registro determinístico de *VM-exit* (trap *fail-closed*) no `LAB-25`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VmExitRecord {
    pub vcpu_id: u32,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub fault_addr: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trapped_opcode: Option<String>,
}

/// Recibo determinístico fechado de isolamento de vCPUs/EPT e FHS do `LAB-25`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HypervisorReceipt {
    pub vcpu_count: usize,
    pub mapped_pages_total: usize,
    pub trapped_vmexits: usize,
    pub ept_isolation_verified: bool,
    pub fhs_policy_digest: String,
    pub state_digest: String,
}

/// Laboratório `LAB-25`: hypervisor determinístico com isolamento EPT/NPT e FHS estrito.
#[derive(Debug, Clone)]
pub struct Lab25Hypervisor {
    _config: HypervisorConfig,
    vm_exits: Vec<VmExitRecord>,
}

impl Lab25Hypervisor {
    pub const LAB_ID: &'static str = "LAB-25";
    pub const COMPONENT_ID: &'static str = "usf.lab25.hypervisor";

    pub fn new(_config: HypervisorConfig) -> Result<Self, UsfError> {
        Err(unimplemented_f8_stub("Lab25Hypervisor::new"))
    }

    pub fn create_vcpu(&mut self, _vcpu_id: u32) -> Result<(), UsfError> {
        Err(unimplemented_f8_stub("Lab25Hypervisor::create_vcpu"))
    }

    pub fn map_guest_page(
        &mut self,
        _vcpu_id: u32,
        _guest_pfn: u64,
        _host_pfn: u64,
        _perms: GuestPagePerms,
    ) -> Result<(), UsfError> {
        Err(unimplemented_f8_stub("Lab25Hypervisor::map_guest_page"))
    }

    pub fn translate_guest_addr(
        &mut self,
        _vcpu_id: u32,
        _guest_addr: u64,
        _access: GuestAccessKind,
    ) -> Result<u64, UsfError> {
        Err(unimplemented_f8_stub(
            "Lab25Hypervisor::translate_guest_addr",
        ))
    }

    pub fn step_vcpu(
        &mut self,
        _vcpu_id: u32,
        _instruction: &GuestInstruction,
    ) -> Result<u64, UsfError> {
        Err(unimplemented_f8_stub("Lab25Hypervisor::step_vcpu"))
    }

    pub fn vm_exits(&self) -> &[VmExitRecord] {
        &self.vm_exits
    }

    pub fn snapshot_to_store(
        &self,
        _store: &mut ArtifactStore,
        _artifact_id: &str,
        _created_at_utc: &str,
    ) -> Result<(HypervisorReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Err(unimplemented_f8_stub("Lab25Hypervisor::snapshot_to_store"))
    }

    /// Política FHS estrita do `LAB-25`:
    /// `/root: DENY`, `/boot: RO_DIGEST_VERIFIED`, `/dev: ALLOWLIST_MINIMAL`.
    pub fn fhs_mount_policy() -> FhsMountPolicy {
        let mut matrix = BTreeMap::new();
        for (path, state) in FhsMountPolicy::default_complementary_matrix() {
            matrix.insert(path, state);
        }
        FhsMountPolicy {
            boot: BootMountMode::RoDigestVerified,
            etc: EtcMountMode::RoSettingsIntentOnly,
            opt: OptMountMode::RoArtifactDigest,
            var: VarMountMode::RwZoneScoped,
            tmp: TmpMountMode::RwEphemeralNoexec,
            home: HomeMountMode::Deny,
            root: RootMountMode::Deny,
            dev: DevMountMode::AllowlistMinimal,
            dev_allowlist: FHS_DEV_MINIMAL_ALLOWLIST
                .iter()
                .map(|path| (*path).to_string())
                .collect(),
            dev_authorized_zones: vec![TrustZone::Z2],
            bound_trust_zone: TrustZone::Z2,
            fhs_compatibility_matrix: matrix,
        }
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P2,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "hypervisor_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_HYPERVISOR_RECEIPT_V1.to_string(),
                schema_ref: hypervisor_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec![
                "hypervisor.vcpu".to_string(),
                "artifact.write".to_string(),
            ],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic EPT/NPT Hypervisor".to_string(),
            plane: Plane::P2,
            trust_zone: TrustZone::Z2,
            production_crypto_allowed: false,
            fhs_mount_policy: Self::fhs_mount_policy(),
            dependencies: Vec::new(),
            runtime_cycles: RuntimeCycleSpec {
                allowed: false,
                runtime_cycle_policy: None,
                startup_order: Vec::new(),
                shutdown_order: Vec::new(),
            },
            ucc_ref,
        }
    }
}
