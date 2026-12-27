//! Fase F7 — Bloco `F7` (Armazenamento, Rede, HTTP C11 e Alocador de Memória C11).
//!
//! Eleva a Universal Systems Foundry de 11/25 para 15/25 laboratórios verificados,
//! integrando 4 laboratórios determinísticos *fail-closed* a `LabManifest`,
//! `UniversalComponentContract`, `PortContract`, `PolicyEngine`, `ExecutionBroker`,
//! `FhsMountPolicy` e `ArtifactStore`:
//!
//! 1. **`LAB-02` (Database B-Tree/WAL)**: banco ordenado B-Tree + Write-Ahead Log (`WAL`)
//!    encadeado por `SHA-256` com transações explícitas e invariante `Committed => Recoverable`.
//! 2. **`LAB-04` (HTTP Server C11)**: manifesto e adaptador USF vinculado ao artefato
//!    `c-systems-labs/src/http_server.c` (`include/http_server.h`), com validação
//!    *fail-closed* contra *request smuggling*, `CRLF` inválido, *path traversal* e limites.
//! 3. **`LAB-05` (Network Protocol)**: máquina de estados determinística *fail-closed*
//!    de *framing*, integridade `SHA-256`, sequência monotônica e *backpressure*.
//! 4. **`LAB-24` (Memory Allocator C11)**: manifesto e adaptador USF vinculado ao artefato
//!    `c-systems-labs/src/memory_allocator.c` (`include/memory_allocator.h`), com arena
//!    alinhada a 16 bytes, *splitting*/*coalescing* e rejeição *fail-closed* de *overflow*,
//!    *double-free*, ponteiro inválido, OOM e corrupção de canário.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::canonical::sha256_digest;
use crate::contracts::{
    EpistemicClaim, EvidenceContract, EvidenceScope, EvidenceVerdict, FhsMountPolicy, LabManifest,
    Plane, PortContract, PortDirection, RuntimeCycleSpec, TransportBinding, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1,
    SCHEMA_UCC_V1,
};

pub const PORT_TYPE_BTREE_WAL_RECEIPT_V1: &str = "usf.f7.btree_wal_receipt.v1";
pub const PORT_TYPE_HTTP_C11_RECEIPT_V1: &str = "usf.f7.http_c11_receipt.v1";
pub const PORT_TYPE_NET_PROTO_RECEIPT_V1: &str = "usf.f7.net_protocol_receipt.v1";
pub const PORT_TYPE_ALLOC_C11_RECEIPT_V1: &str = "usf.f7.memory_allocator_c11_receipt.v1";

pub fn btree_wal_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f7.btree_wal_receipt.v1")
}

pub fn http_c11_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f7.http_c11_receipt.v1")
}

pub fn net_protocol_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f7.net_protocol_receipt.v1")
}

pub fn memory_allocator_c11_receipt_schema_ref() -> String {
    sha256_digest(b"usf.schema.f7.memory_allocator_c11_receipt.v1")
}

pub fn build_f7_evidence(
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
            environment: "usf-f7-deterministic-sandbox".to_string(),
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

/// Vínculo criptográfico fechado de um laboratório USF com seu artefato-fonte C11
/// em `c-systems-labs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C11ArtifactBinding {
    pub header_path: String,
    pub source_path: String,
    pub header_sha256: String,
    pub source_sha256: String,
    pub c_standard: String,
    pub sanitizers_required: Vec<String>,
}

// ============================================================================
// 1. LAB-02 (F7 / P4) — Contratos & Recibo: Database B-Tree/WAL Determinístico
// ============================================================================

/// Configuração explícita e limitada do banco B-Tree/WAL (`LAB-02`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BTreeWalConfig {
    /// Ordem mínima da B-Tree (`>= 3`; máximo de chaves por nó = `order - 1`).
    pub order: usize,
    pub max_key_bytes: usize,
    pub max_value_bytes: usize,
    pub max_entries: usize,
}

impl Default for BTreeWalConfig {
    fn default() -> Self {
        Self {
            order: 4,
            max_key_bytes: 128,
            max_value_bytes: 4096,
            max_entries: 4096,
        }
    }
}

/// Operação registrada no Write-Ahead Log (`WAL`) do `LAB-02`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "SCREAMING_SNAKE_CASE")]
pub enum WalOp {
    Begin,
    Put { key: String, value: String },
    Delete { key: String },
    Commit,
    Abort,
}

/// Entrada fechada e encadeada por `SHA-256` no WAL do `LAB-02`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalEntry {
    pub lsn: u64,
    pub tx_id: u64,
    pub op: WalOp,
    pub prev_hash: String,
    pub entry_hash: String,
}

/// Recibo determinístico fechado do estado e recuperação do `LAB-02`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct BTreeWalReceipt {
    pub order: usize,
    pub tree_height: usize,
    pub key_count: usize,
    pub committed_tx_count: usize,
    pub wal_len: usize,
    pub wal_head_hash: String,
    pub state_digest: String,
    pub recovery_verified: bool,
}

/// Manifesto e contrato do `LAB-02` (Database B-Tree/WAL).
#[derive(Debug, Clone)]
pub struct Lab02BTreeWalDb {
    pub(crate) config: BTreeWalConfig,
}

impl Lab02BTreeWalDb {
    pub const COMPONENT_ID: &'static str = "usf.lab02.btree-wal-db";
    pub const LAB_ID: &'static str = "LAB-02";

    pub fn config(&self) -> BTreeWalConfig {
        self.config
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
                port_id: "btree_wal_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_BTREE_WAL_RECEIPT_V1.to_string(),
                schema_ref: btree_wal_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["db.write".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic B-Tree/WAL Database".to_string(),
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
// 2. LAB-04 (F7 / P4) — Contratos & Recibo: HTTP Server C11 (c-systems-labs)
// ============================================================================

/// Limites explícitos em paridade com `c-systems-labs/include/http_server.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpServerLimits {
    pub max_request_line: usize,
    pub max_uri_len: usize,
    pub max_headers: usize,
    pub max_header_bytes: usize,
    pub max_body_bytes: usize,
}

impl Default for HttpServerLimits {
    fn default() -> Self {
        Self {
            max_request_line: 2048,
            max_uri_len: 1024,
            max_headers: 32,
            max_header_bytes: 8192,
            max_body_bytes: 65536,
        }
    }
}

/// Requisição HTTP/1.1 validada pelo adaptador `LAB-04`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpParsedRequest {
    pub method: String,
    pub uri: String,
    pub version: String,
    pub headers: BTreeMap<String, String>,
    pub content_length: usize,
    pub body_digest: String,
}

/// Recibo determinístico fechado do adaptador `LAB-04` (HTTP Server C11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HttpServerC11Receipt {
    pub c11_binding: C11ArtifactBinding,
    pub method: String,
    pub uri: String,
    pub status_code: u16,
    pub request_digest: String,
    pub smuggling_guard_active: bool,
}

/// Adaptador e manifesto USF para `LAB-04` (`c-systems-labs/src/http_server.c`).
#[derive(Debug, Default)]
pub struct Lab04HttpServerC11;

impl Lab04HttpServerC11 {
    pub const COMPONENT_ID: &'static str = "usf.lab04.http-server-c11";
    pub const LAB_ID: &'static str = "LAB-04";
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/http_server.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/http_server.c";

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
                port_id: "http_c11_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_HTTP_C11_RECEIPT_V1.to_string(),
                schema_ref: http_c11_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::HttpLocal),
            }],
            requested_permissions: vec!["http.parse".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "C11 Fail-Closed HTTP/1.1 Server Adapter".to_string(),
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
// 3. LAB-05 (F7 / P5) — Contratos & Recibo: Network Protocol (Framing/Backpressure)
// ============================================================================

/// Estado fechado da máquina de estados do protocolo de rede (`LAB-05`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetProtocolState {
    Idle,
    Streaming,
    Backpressured,
    Closed,
    Faulted,
}

/// Limites explícitos de *framing* e *backpressure* do `LAB-05`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProtocolLimits {
    pub max_frame_bytes: usize,
    pub max_inflight_frames: usize,
    pub max_buffer_bytes: usize,
}

impl Default for NetProtocolLimits {
    fn default() -> Self {
        Self {
            max_frame_bytes: 4096,
            max_inflight_frames: 8,
            max_buffer_bytes: 16384,
        }
    }
}

/// Frame decodificado e verificado criptograficamente pelo `LAB-05`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct DecodedFrame {
    pub version: u8,
    pub flags: u8,
    pub seq_no: u64,
    pub payload_len: usize,
    pub payload_digest: String,
    pub payload: Vec<u8>,
}

/// Recibo determinístico fechado da máquina de estados do `LAB-05`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetProtocolReceipt {
    pub state: NetProtocolState,
    pub frames_decoded: u64,
    pub frames_acked: u64,
    pub inflight_frames: usize,
    pub last_seq_no: Option<u64>,
    pub transcript_digest: String,
}

/// Máquina de estados de protocolo de rede com *framing* e *backpressure* (`LAB-05`).
#[derive(Debug, Clone)]
pub struct Lab05NetProtocol {
    pub(crate) limits: NetProtocolLimits,
}

impl Lab05NetProtocol {
    pub const COMPONENT_ID: &'static str = "usf.lab05.net-protocol";
    pub const LAB_ID: &'static str = "LAB-05";

    pub fn limits(&self) -> NetProtocolLimits {
        self.limits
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
                port_id: "net_protocol_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_NET_PROTO_RECEIPT_V1.to_string(),
                schema_ref: net_protocol_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::UnixSocket),
            }],
            requested_permissions: vec!["net.frame".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "Deterministic Fail-Closed Network Protocol".to_string(),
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
// 4. LAB-24 (F7 / P1) — Contratos & Recibo: Memory Allocator C11 (c-systems-labs)
// ============================================================================

/// Configuração da arena do alocador `LAB-24` em paridade com `memory_allocator.h`.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AllocatorArenaConfig {
    pub arena_bytes: usize,
    pub alignment: usize,
}

impl Default for AllocatorArenaConfig {
    fn default() -> Self {
        Self {
            arena_bytes: 4096,
            alignment: 16,
        }
    }
}

/// Recibo determinístico fechado do adaptador `LAB-24` (Memory Allocator C11).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MemoryAllocatorC11Receipt {
    pub c11_binding: C11ArtifactBinding,
    pub arena_bytes: usize,
    pub alignment: usize,
    pub live_allocations: usize,
    pub used_bytes: usize,
    pub free_bytes: usize,
    pub free_blocks: usize,
    pub coalesced_merges: usize,
    pub canary_intact: bool,
    pub state_digest: String,
}

/// Adaptador e manifesto USF para `LAB-24` (`c-systems-labs/src/memory_allocator.c`).
#[derive(Debug, Clone)]
pub struct Lab24MemoryAllocatorC11 {
    pub(crate) config: AllocatorArenaConfig,
}

impl Lab24MemoryAllocatorC11 {
    pub const COMPONENT_ID: &'static str = "usf.lab24.memory-allocator-c11";
    pub const LAB_ID: &'static str = "LAB-24";
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/memory_allocator.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/memory_allocator.c";
    pub const MA_ALIGNMENT: usize = 16;

    pub fn config(&self) -> AllocatorArenaConfig {
        self.config
    }

    pub fn fhs_mount_policy() -> FhsMountPolicy {
        FhsMountPolicy::strict_for_zone(TrustZone::Z2)
    }

    pub fn ucc(artifact_ref: String) -> UniversalComponentContract {
        UniversalComponentContract {
            schema_version: SCHEMA_UCC_V1.to_string(),
            component_id: Self::COMPONENT_ID.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            plane: Plane::P1,
            version: "0.1.0".to_string(),
            epistemic_claim: EpistemicClaim::Implemented,
            ports: vec![PortContract {
                schema_version: SCHEMA_PC_V1.to_string(),
                port_id: "memory_allocator_c11_receipt_out".to_string(),
                direction: PortDirection::Out,
                port_type: PORT_TYPE_ALLOC_C11_RECEIPT_V1.to_string(),
                schema_ref: memory_allocator_c11_receipt_schema_ref(),
                version_range: "^0.1.0".to_string(),
                transport_binding: Some(TransportBinding::InProcessIpc),
            }],
            requested_permissions: vec!["mem.alloc".to_string(), "artifact.write".to_string()],
            artifact_ref,
            policy_decision_ref: None,
            evidence_refs: Vec::new(),
        }
    }

    pub fn manifest(ucc_ref: String) -> LabManifest {
        LabManifest {
            schema_version: SCHEMA_LAB_MANIFEST_V1.to_string(),
            lab_id: Self::LAB_ID.to_string(),
            name: "C11 Fail-Closed Arena Memory Allocator Adapter".to_string(),
            plane: Plane::P1,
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
