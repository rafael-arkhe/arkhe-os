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
//! 3. **`LAB-21` (Network Protocol)**: máquina de estados determinística *fail-closed*
//!    de *framing*, integridade `SHA-256`, sequência monotônica e *backpressure*.
//! 4. **`LAB-24` (Memory Allocator C11)**: manifesto e adaptador USF vinculado ao artefato
//!    `c-systems-labs/src/memory_allocator.c` (`include/memory_allocator.h`), com arena
//!    alinhada a 16 bytes, *splitting*/*coalescing* e rejeição *fail-closed* de *overflow*,
//!    *double-free*, ponteiro inválido, OOM e corrupção de canário.

use std::collections::{BTreeMap, VecDeque};
use std::fs;
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_struct_digest, canonicalize_struct, normalize_nfc, sha256_bytes_hex, sha256_digest,
};
use crate::contracts::{
    validate_lab_domain, ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract,
    EvidenceScope, EvidenceVerdict, FhsMountPolicy, LabManifest, Plane, PortContract,
    PortDirection, RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract,
    UsfError, SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::store::ArtifactStore;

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

/// Retorna a raiz do repositório `arkhe-os` a partir de `CARGO_MANIFEST_DIR`.
pub fn default_repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .and_then(Path::parent)
        .map(Path::to_path_buf)
        .unwrap_or_else(|| PathBuf::from("."))
}

pub fn build_f7_evidence(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    build_f7_evidence_with_refs(
        evidence_id,
        lab_id,
        check_id,
        subject_digest,
        Vec::new(),
        observed_at_utc,
    )
}

pub fn build_f7_evidence_with_refs(
    evidence_id: String,
    lab_id: &str,
    check_id: &str,
    subject_digest: String,
    extra_artifact_refs: Vec<String>,
    observed_at_utc: &str,
) -> Result<EvidenceContract, UsfError> {
    let mut artifact_refs = vec![subject_digest.clone()];
    for extra in extra_artifact_refs {
        if !artifact_refs.contains(&extra) {
            artifact_refs.push(extra);
        }
    }
    let evc = EvidenceContract {
        schema_version: SCHEMA_EVC_V1.to_string(),
        evidence_id,
        subject_artifact_digest: subject_digest,
        scope: EvidenceScope {
            lab_id: lab_id.to_string(),
            environment: "usf-f7-deterministic-sandbox".to_string(),
            constraints: vec!["fail-closed".to_string(), "no-network".to_string()],
        },
        verdict: EvidenceVerdict::Pass,
        check_id: check_id.to_string(),
        artifact_refs,
        no_auto_generalization: true,
        observed_at_utc: observed_at_utc.to_string(),
    };
    evc.validate()?;
    Ok(evc)
}

/// Evidência criptográfica fechada de execução dos binários C11 reais sob sanitizers
/// (`ASan+UBSan`, `TSan`) em `c-systems-labs/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct C11SanitizerEvidence {
    pub binary_path: String,
    pub binary_sha256: String,
    pub report_sha256: String,
    pub sanitizers_executed: Vec<String>,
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
    #[serde(default)]
    pub sanitizer_suite_verified: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer_binary_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sanitizer_report_sha256: Option<String>,
}

fn validate_sha256_ref(field: &str, value: &str) -> Result<(), UsfError> {
    let Some(hex_part) = value.strip_prefix("sha256:") else {
        return Err(UsfError::SchemaValidation {
            detail: format!("campo '{field}' deve iniciar com 'sha256:' (recebido '{value}')"),
        });
    };
    if hex_part.len() != 64 || !hex_part.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(UsfError::SchemaValidation {
            detail: format!("campo '{field}' deve conter digest SHA-256 de 64 hexadecimais"),
        });
    }
    Ok(())
}

impl C11ArtifactBinding {
    /// Anexa evidência criptográfica verificada da execução real sob sanitizers
    /// (`ASan+UBSan`/`TSan`), validando *fail-closed* os digests `SHA-256` e a
    /// cobertura de todos os sanitizers obrigatórios do laboratório.
    pub fn with_sanitizer_evidence(
        mut self,
        evidence: &C11SanitizerEvidence,
    ) -> Result<Self, UsfError> {
        if evidence.binary_path.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "C11SanitizerEvidence exige binary_path não vazio".to_string(),
            });
        }
        validate_sha256_ref("binary_sha256", &evidence.binary_sha256)?;
        validate_sha256_ref("report_sha256", &evidence.report_sha256)?;
        if evidence.sanitizers_executed.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "C11SanitizerEvidence exige ao menos um sanitizer executado".to_string(),
            });
        }
        for req in &self.sanitizers_required {
            if !evidence.sanitizers_executed.iter().any(|s| s == req) {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "sanitizer obrigatório '{req}' não foi executado na verificação C11 de '{}'",
                        self.source_path
                    ),
                });
            }
        }
        self.sanitizer_suite_verified = true;
        self.sanitizer_binary_sha256 = Some(evidence.binary_sha256.clone());
        self.sanitizer_report_sha256 = Some(evidence.report_sha256.clone());
        Ok(self)
    }

    /// Verifica a integridade dos arquivos-fonte C11 (`.h` + `.c`) e a presença dos
    /// símbolos obrigatórios no cabeçalho, delegando para [`verify_c11_binding`].
    pub fn verify_files(
        repo_root: &Path,
        header_rel: &str,
        source_rel: &str,
        required_header_symbols: &[&str],
        sanitizers_required: Vec<String>,
    ) -> Result<Self, UsfError> {
        verify_c11_binding(
            repo_root,
            header_rel,
            source_rel,
            required_header_symbols,
            sanitizers_required,
        )
    }

    pub(crate) fn extra_evidence_digests(&self) -> Vec<String> {
        let mut refs = Vec::new();
        if let Some(ref digest) = self.sanitizer_binary_sha256 {
            refs.push(digest.clone());
        }
        if let Some(ref digest) = self.sanitizer_report_sha256 {
            refs.push(digest.clone());
        }
        refs
    }
}

/// Verifica a integridade dos arquivos-fonte C11 (`.h` + `.c`) e a presença dos
/// símbolos obrigatórios no cabeçalho, retornando seu vínculo criptográfico `SHA-256`.
pub fn verify_c11_binding(
    repo_root: &Path,
    header_rel: &str,
    source_rel: &str,
    required_header_symbols: &[&str],
    sanitizers_required: Vec<String>,
) -> Result<C11ArtifactBinding, UsfError> {
    let header_full = repo_root.join(header_rel);
    let source_full = repo_root.join(source_rel);

    let header_bytes = fs::read(&header_full).map_err(|err| UsfError::ArtifactIntegrity {
        artifact_id: header_rel.to_string(),
        detail: format!(
            "falha ao ler cabeçalho C11 '{}': {err}",
            header_full.display()
        ),
    })?;
    let source_bytes = fs::read(&source_full).map_err(|err| UsfError::ArtifactIntegrity {
        artifact_id: source_rel.to_string(),
        detail: format!("falha ao ler fonte C11 '{}': {err}", source_full.display()),
    })?;

    if header_bytes.is_empty() || source_bytes.is_empty() {
        return Err(UsfError::ArtifactIntegrity {
            artifact_id: source_rel.to_string(),
            detail: "artefato-fonte C11 vazio rejeitado fail-closed".to_string(),
        });
    }

    let header_text = std::str::from_utf8(&header_bytes).map_err(|err| UsfError::InvalidUtf8 {
        detail: format!("cabeçalho C11 '{header_rel}' não é UTF-8 válido: {err}"),
    })?;
    for sym in required_header_symbols {
        if !header_text.contains(sym) {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: header_rel.to_string(),
                detail: format!("símbolo obrigatório '{sym}' ausente em '{header_rel}'"),
            });
        }
    }

    Ok(C11ArtifactBinding {
        header_path: header_rel.to_string(),
        source_path: source_rel.to_string(),
        header_sha256: sha256_digest(&header_bytes),
        source_sha256: sha256_digest(&source_bytes),
        c_standard: "c11".to_string(),
        sanitizers_required,
        sanitizer_suite_verified: false,
        sanitizer_binary_sha256: None,
        sanitizer_report_sha256: None,
    })
}

pub const C11_HOG_PERCEPTRON_HEADER_REL: &str = "c-systems-labs/include/arkhe_hog_perceptron.h";
pub const C11_HOG_PERCEPTRON_SOURCE_REL: &str = "c-systems-labs/src/arkhe_hog_perceptron.c";
pub const C11_HOG_CLI_SOURCE_REL: &str = "c-systems-labs/src/arkhe_hog_cli.c";

/// Verifica a integridade dos arquivos-fonte C11 (`arkhe_hog_perceptron.h` e
/// `arkhe_hog_perceptron.c`) e retorna seu vínculo criptográfico `SHA-256`.
pub fn verify_hog_perceptron_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
    verify_c11_binding(
        repo_root,
        C11_HOG_PERCEPTRON_HEADER_REL,
        C11_HOG_PERCEPTRON_SOURCE_REL,
        &[
            "arkhe_perc_status_t",
            "ARKHE_HOG_SERIALIZED_SIZE",
            "arkhe_hog_extract_features",
            "arkhe_hog_classify",
        ],
        vec!["address".to_string(), "undefined".to_string()],
    )
}

/// Verifica a integridade dos arquivos-fonte C11 (`arkhe_hog_perceptron.h` e
/// `arkhe_hog_cli.c`) e retorna seu vínculo criptográfico `SHA-256`.
pub fn verify_hog_cli_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
    verify_c11_binding(
        repo_root,
        C11_HOG_PERCEPTRON_HEADER_REL,
        C11_HOG_CLI_SOURCE_REL,
        &[
            "arkhe_perc_status_t",
            "ARKHE_HOG_SERIALIZED_SIZE",
            "arkhe_hog_model_deserialize",
            "arkhe_hog_classify",
        ],
        vec![
            "address".to_string(),
            "undefined".to_string(),
            "thread".to_string(),
        ],
    )
}

// ============================================================================
// 1. LAB-02 (F7 / P4) — Database B-Tree/WAL Determinístico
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

#[derive(Serialize)]
struct WalEntryPreimage<'a> {
    lsn: u64,
    tx_id: u64,
    op: &'a WalOp,
    prev_hash: &'a str,
}

fn wal_genesis_hash() -> String {
    sha256_digest(b"usf.lab02.wal.genesis.v1")
}

fn compute_wal_entry_hash(
    lsn: u64,
    tx_id: u64,
    op: &WalOp,
    prev_hash: &str,
) -> Result<String, UsfError> {
    canonical_struct_digest(&WalEntryPreimage {
        lsn,
        tx_id,
        op,
        prev_hash,
    })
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

#[derive(Debug, Clone, PartialEq, Eq)]
struct BTreeNode {
    entries: Vec<(String, String)>,
    children: Vec<BTreeNode>,
}

impl BTreeNode {
    fn new_leaf() -> Self {
        Self {
            entries: Vec::new(),
            children: Vec::new(),
        }
    }

    fn is_leaf(&self) -> bool {
        self.children.is_empty()
    }

    fn get(&self, key: &str) -> Option<&str> {
        match self.entries.binary_search_by(|(k, _)| k.as_str().cmp(key)) {
            Ok(idx) => Some(self.entries[idx].1.as_str()),
            Err(idx) => {
                if self.is_leaf() {
                    None
                } else {
                    self.children[idx].get(key)
                }
            }
        }
    }

    fn insert_recursive(
        &mut self,
        key: String,
        value: String,
        max_keys: usize,
    ) -> Option<((String, String), BTreeNode)> {
        match self.entries.binary_search_by(|(k, _)| k.cmp(&key)) {
            Ok(idx) => {
                self.entries[idx].1 = value;
                None
            }
            Err(idx) => {
                if self.is_leaf() {
                    self.entries.insert(idx, (key, value));
                } else if let Some((promoted, right_child)) =
                    self.children[idx].insert_recursive(key, value, max_keys)
                {
                    self.entries.insert(idx, promoted);
                    self.children.insert(idx + 1, right_child);
                }

                if self.entries.len() > max_keys {
                    let mid = self.entries.len() / 2;
                    let right_entries = self.entries.split_off(mid + 1);
                    let promoted = self.entries.pop().expect("mid existe após split");
                    let right_children = if self.is_leaf() {
                        Vec::new()
                    } else {
                        self.children.split_off(mid + 1)
                    };
                    Some((
                        promoted,
                        BTreeNode {
                            entries: right_entries,
                            children: right_children,
                        },
                    ))
                } else {
                    None
                }
            }
        }
    }

    fn collect_sorted(&self, out: &mut Vec<(String, String)>) {
        if self.is_leaf() {
            out.extend(self.entries.iter().cloned());
        } else {
            for (i, entry) in self.entries.iter().enumerate() {
                self.children[i].collect_sorted(out);
                out.push(entry.clone());
            }
            if let Some(last) = self.children.last() {
                last.collect_sorted(out);
            }
        }
    }

    fn verify_invariants(
        &self,
        max_keys: usize,
        min_bound: Option<&str>,
        max_bound: Option<&str>,
    ) -> Result<usize, UsfError> {
        if self.entries.len() > max_keys {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-02 nó B-Tree excede limite de chaves ({} > {max_keys})",
                    self.entries.len()
                ),
            });
        }
        for pair in self.entries.windows(2) {
            if pair[0].0 >= pair[1].0 {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-02 chaves fora de ordem estrita no nó B-Tree".to_string(),
                });
            }
        }
        for (k, _) in &self.entries {
            if let Some(lo) = min_bound {
                if k.as_str() <= lo {
                    return Err(UsfError::ExecutionFailed {
                        detail: "LAB-02 violação de limite inferior na B-Tree".to_string(),
                    });
                }
            }
            if let Some(hi) = max_bound {
                if k.as_str() >= hi {
                    return Err(UsfError::ExecutionFailed {
                        detail: "LAB-02 violação de limite superior na B-Tree".to_string(),
                    });
                }
            }
        }
        if self.is_leaf() {
            return Ok(1);
        }
        if self.children.len() != self.entries.len() + 1 {
            return Err(UsfError::ExecutionFailed {
                detail: "LAB-02 contagem de filhos inconsistente no nó interno B-Tree".to_string(),
            });
        }
        let mut expected_height: Option<usize> = None;
        for i in 0..self.children.len() {
            let child_lo = if i == 0 {
                min_bound
            } else {
                Some(self.entries[i - 1].0.as_str())
            };
            let child_hi = if i < self.entries.len() {
                Some(self.entries[i].0.as_str())
            } else {
                max_bound
            };
            let h = self.children[i].verify_invariants(max_keys, child_lo, child_hi)?;
            match expected_height {
                None => expected_height = Some(h),
                Some(eh) if eh != h => {
                    return Err(UsfError::ExecutionFailed {
                        detail: "LAB-02 B-Tree desbalanceada (folhas em alturas distintas)"
                            .to_string(),
                    });
                }
                _ => {}
            }
        }
        Ok(expected_height.unwrap_or(0) + 1)
    }
}

/// Banco de dados B-Tree + WAL determinístico *fail-closed* (`LAB-02`, `P4`).
#[derive(Debug, Clone)]
pub struct Lab02BTreeWalDb {
    pub(crate) config: BTreeWalConfig,
    root: BTreeNode,
    key_count: usize,
    wal: Vec<WalEntry>,
    wal_head_hash: String,
    next_lsn: u64,
    next_tx_id: u64,
    committed_tx_count: usize,
    pending_txs: BTreeMap<u64, Vec<WalOp>>,
}

impl Lab02BTreeWalDb {
    pub const COMPONENT_ID: &'static str = "usf.lab02.btree-wal-db";
    pub const LAB_ID: &'static str = "LAB-02";

    pub fn new(config: BTreeWalConfig) -> Result<Self, UsfError> {
        if config.order < 3
            || config.max_key_bytes == 0
            || config.max_value_bytes == 0
            || config.max_entries == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-02 BTreeWalConfig exige order >= 3 e limites positivos".to_string(),
            });
        }
        Ok(Self {
            config,
            root: BTreeNode::new_leaf(),
            key_count: 0,
            wal: Vec::new(),
            wal_head_hash: wal_genesis_hash(),
            next_lsn: 1,
            next_tx_id: 1,
            committed_tx_count: 0,
            pending_txs: BTreeMap::new(),
        })
    }

    pub fn config(&self) -> BTreeWalConfig {
        self.config
    }

    pub fn wal(&self) -> &[WalEntry] {
        &self.wal
    }

    pub fn len(&self) -> usize {
        self.key_count
    }

    pub fn is_empty(&self) -> bool {
        self.key_count == 0
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        let normalized = normalize_nfc(key);
        self.root.get(&normalized)
    }

    pub fn range_scan(&self, start_inclusive: &str, end_inclusive: &str) -> Vec<(String, String)> {
        let mut all = Vec::with_capacity(self.key_count);
        self.root.collect_sorted(&mut all);
        all.into_iter()
            .filter(|(k, _)| k.as_str() >= start_inclusive && k.as_str() <= end_inclusive)
            .collect()
    }

    pub fn tree_height(&self) -> Result<usize, UsfError> {
        self.root
            .verify_invariants(self.config.order - 1, None, None)
    }

    fn append_wal(&mut self, tx_id: u64, op: WalOp) -> Result<WalEntry, UsfError> {
        let lsn = self.next_lsn;
        let entry_hash = compute_wal_entry_hash(lsn, tx_id, &op, &self.wal_head_hash)?;
        let entry = WalEntry {
            lsn,
            tx_id,
            op,
            prev_hash: self.wal_head_hash.clone(),
            entry_hash: entry_hash.clone(),
        };
        self.wal.push(entry.clone());
        self.wal_head_hash = entry_hash;
        self.next_lsn += 1;
        Ok(entry)
    }

    fn validate_key(&self, key: &str) -> Result<String, UsfError> {
        let norm = normalize_nfc(key);
        if norm.is_empty()
            || norm.len() > self.config.max_key_bytes
            || norm.contains('\0')
            || norm.contains("..")
            || norm.bytes().any(|b| b.is_ascii_control())
        {
            return Err(UsfError::SchemaValidation {
                detail: format!("LAB-02 chave inválida ou fora dos limites: '{key}'"),
            });
        }
        Ok(norm)
    }

    fn validate_value(&self, value: &str) -> Result<String, UsfError> {
        let norm = normalize_nfc(value);
        if norm.len() > self.config.max_value_bytes || norm.contains('\0') {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-02 valor excede max_value_bytes ou contém byte NUL".to_string(),
            });
        }
        Ok(norm)
    }

    fn apply_put_in_memory(&mut self, key: String, value: String) -> Result<(), UsfError> {
        let exists = self.root.get(&key).is_some();
        if !exists && self.key_count >= self.config.max_entries {
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-02 capacidade máxima de registros excedida ({})",
                    self.config.max_entries
                ),
            });
        }
        let max_keys = self.config.order - 1;
        if let Some((promoted, right_child)) = self.root.insert_recursive(key, value, max_keys) {
            let old_root = std::mem::replace(&mut self.root, BTreeNode::new_leaf());
            self.root.entries.push(promoted);
            self.root.children.push(old_root);
            self.root.children.push(right_child);
        }
        if !exists {
            self.key_count += 1;
        }
        Ok(())
    }

    fn apply_delete_in_memory(&mut self, key: &str) {
        if self.root.get(key).is_none() {
            return;
        }
        let mut all = Vec::with_capacity(self.key_count);
        self.root.collect_sorted(&mut all);
        all.retain(|(k, _)| k != key);
        self.root = BTreeNode::new_leaf();
        self.key_count = 0;
        for (k, v) in all {
            let _ = self.apply_put_in_memory(k, v);
        }
    }

    /// Inicia uma transação explícita registrada no WAL.
    pub fn begin_tx(&mut self) -> Result<u64, UsfError> {
        let tx_id = self.next_tx_id;
        self.next_tx_id += 1;
        self.append_wal(tx_id, WalOp::Begin)?;
        self.pending_txs.insert(tx_id, Vec::new());
        Ok(tx_id)
    }

    /// Registra uma escrita `Put` na transação ativa (visível apenas após `commit_tx`).
    pub fn tx_put(&mut self, tx_id: u64, key: &str, value: &str) -> Result<(), UsfError> {
        if !self.pending_txs.contains_key(&tx_id) {
            return Err(UsfError::ExecutionFailed {
                detail: format!("LAB-02 transação inexistente ou já finalizada: {tx_id}"),
            });
        }
        let k = self.validate_key(key)?;
        let v = self.validate_value(value)?;
        let op = WalOp::Put { key: k, value: v };
        self.append_wal(tx_id, op.clone())?;
        if let Some(ops) = self.pending_txs.get_mut(&tx_id) {
            ops.push(op);
        }
        Ok(())
    }

    /// Registra uma remoção `Delete` na transação ativa (efetivada apenas após `commit_tx`).
    pub fn tx_delete(&mut self, tx_id: u64, key: &str) -> Result<(), UsfError> {
        if !self.pending_txs.contains_key(&tx_id) {
            return Err(UsfError::ExecutionFailed {
                detail: format!("LAB-02 transação inexistente ou já finalizada: {tx_id}"),
            });
        }
        let k = self.validate_key(key)?;
        let op = WalOp::Delete { key: k };
        self.append_wal(tx_id, op.clone())?;
        if let Some(ops) = self.pending_txs.get_mut(&tx_id) {
            ops.push(op);
        }
        Ok(())
    }

    /// Efetiva a transação no WAL (`WalOp::Commit`) antes de aplicar na B-Tree
    /// (*Write-Ahead Logging*, garantindo `Committed => Recoverable`).
    pub fn commit_tx(&mut self, tx_id: u64) -> Result<(), UsfError> {
        let ops = self
            .pending_txs
            .remove(&tx_id)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!("LAB-02 transação inexistente ou já finalizada: {tx_id}"),
            })?;

        // Pré-checagem de capacidade antes de gravar Commit no WAL (fail-closed).
        let mut simulated_keys: BTreeMap<String, bool> = BTreeMap::new();
        let mut current = Vec::with_capacity(self.key_count);
        self.root.collect_sorted(&mut current);
        for (k, _) in current {
            simulated_keys.insert(k, true);
        }
        for op in &ops {
            match op {
                WalOp::Put { key, .. } => {
                    simulated_keys.insert(key.clone(), true);
                }
                WalOp::Delete { key } => {
                    simulated_keys.remove(key);
                }
                _ => {}
            }
        }
        if simulated_keys.len() > self.config.max_entries {
            self.pending_txs.insert(tx_id, ops);
            return Err(UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-02 commit da tx {tx_id} excederia max_entries ({})",
                    self.config.max_entries
                ),
            });
        }

        // Write-Ahead: Commit no WAL antes de mutar a B-Tree.
        self.append_wal(tx_id, WalOp::Commit)?;
        for op in ops {
            match op {
                WalOp::Put { key, value } => self.apply_put_in_memory(key, value)?,
                WalOp::Delete { key } => self.apply_delete_in_memory(&key),
                _ => {}
            }
        }
        self.committed_tx_count += 1;
        Ok(())
    }

    /// Aborta explicitamente a transação ativa sem alterar a B-Tree.
    pub fn abort_tx(&mut self, tx_id: u64) -> Result<(), UsfError> {
        if self.pending_txs.remove(&tx_id).is_none() {
            return Err(UsfError::ExecutionFailed {
                detail: format!("LAB-02 transação inexistente ou já finalizada: {tx_id}"),
            });
        }
        self.append_wal(tx_id, WalOp::Abort)?;
        Ok(())
    }

    /// Verifica integralmente a cadeia `SHA-256` e a monotonicidade de `lsn` do WAL (*fail-closed*).
    pub fn verify_wal_chain(wal: &[WalEntry]) -> Result<String, UsfError> {
        let mut expected_prev = wal_genesis_hash();
        for (idx, entry) in wal.iter().enumerate() {
            let expected_lsn = (idx as u64) + 1;
            if entry.lsn != expected_lsn {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("wal-lsn-{}", entry.lsn),
                    detail: format!(
                        "LAB-02 LSN fora de sequência: esperado {expected_lsn}, recebido {}",
                        entry.lsn
                    ),
                });
            }
            if entry.prev_hash != expected_prev {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("wal-lsn-{}", entry.lsn),
                    detail: format!(
                        "LAB-02 cadeia WAL quebrada em LSN {}: prev_hash divergente",
                        entry.lsn
                    ),
                });
            }
            let recomputed =
                compute_wal_entry_hash(entry.lsn, entry.tx_id, &entry.op, &entry.prev_hash)?;
            if recomputed != entry.entry_hash {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("wal-lsn-{}", entry.lsn),
                    detail: format!(
                        "LAB-02 entrada WAL adulterada em LSN {}: esperado '{}', calculado '{recomputed}'",
                        entry.lsn, entry.entry_hash
                    ),
                });
            }
            expected_prev = recomputed;
        }
        Ok(expected_prev)
    }

    /// Reconstrói o banco exclusivamente a partir de um WAL persistido (*crash recovery*),
    /// aplicando **apenas** transações com `WalOp::Commit` e descartando transações
    /// abortadas ou interrompidas antes do commit (`Committed => Recoverable`).
    pub fn recover_from_wal(config: BTreeWalConfig, wal: Vec<WalEntry>) -> Result<Self, UsfError> {
        let head_hash = Self::verify_wal_chain(&wal)?;
        let mut db = Self::new(config)?;

        let mut staged: BTreeMap<u64, Vec<WalOp>> = BTreeMap::new();
        let mut max_tx_id = 0u64;

        for entry in &wal {
            max_tx_id = max_tx_id.max(entry.tx_id);
            match &entry.op {
                WalOp::Begin => {
                    if staged.insert(entry.tx_id, Vec::new()).is_some() {
                        return Err(UsfError::ArtifactIntegrity {
                            artifact_id: format!("wal-tx-{}", entry.tx_id),
                            detail: format!("LAB-02 Begin duplicado para tx {}", entry.tx_id),
                        });
                    }
                }
                WalOp::Put { key, value } => {
                    let k = db.validate_key(key)?;
                    let v = db.validate_value(value)?;
                    let buf = staged.get_mut(&entry.tx_id).ok_or_else(|| {
                        UsfError::ArtifactIntegrity {
                            artifact_id: format!("wal-tx-{}", entry.tx_id),
                            detail: format!("LAB-02 Put sem Begin para tx {}", entry.tx_id),
                        }
                    })?;
                    buf.push(WalOp::Put { key: k, value: v });
                }
                WalOp::Delete { key } => {
                    let k = db.validate_key(key)?;
                    let buf = staged.get_mut(&entry.tx_id).ok_or_else(|| {
                        UsfError::ArtifactIntegrity {
                            artifact_id: format!("wal-tx-{}", entry.tx_id),
                            detail: format!("LAB-02 Delete sem Begin para tx {}", entry.tx_id),
                        }
                    })?;
                    buf.push(WalOp::Delete { key: k });
                }
                WalOp::Commit => {
                    let ops =
                        staged
                            .remove(&entry.tx_id)
                            .ok_or_else(|| UsfError::ArtifactIntegrity {
                                artifact_id: format!("wal-tx-{}", entry.tx_id),
                                detail: format!("LAB-02 Commit sem Begin para tx {}", entry.tx_id),
                            })?;
                    for op in ops {
                        match op {
                            WalOp::Put { key, value } => db.apply_put_in_memory(key, value)?,
                            WalOp::Delete { key } => db.apply_delete_in_memory(&key),
                            _ => {}
                        }
                    }
                    db.committed_tx_count += 1;
                }
                WalOp::Abort => {
                    if staged.remove(&entry.tx_id).is_none() {
                        return Err(UsfError::ArtifactIntegrity {
                            artifact_id: format!("wal-tx-{}", entry.tx_id),
                            detail: format!("LAB-02 Abort sem Begin para tx {}", entry.tx_id),
                        });
                    }
                }
            }
        }

        // Transações que permaneceram em `staged` não tiveram `Commit` antes do crash:
        // são descartadas automaticamente (atomicidade).
        db.wal_head_hash = head_hash;
        db.next_lsn = (wal.len() as u64) + 1;
        db.next_tx_id = max_tx_id + 1;
        db.wal = wal;
        db.tree_height()?;
        Ok(db)
    }

    pub fn state_digest(&self) -> Result<String, UsfError> {
        let mut sorted = Vec::with_capacity(self.key_count);
        self.root.collect_sorted(&mut sorted);
        canonical_struct_digest(&sorted)
    }

    /// Verifica invariantes B-Tree, reexecuta *crash recovery* sobre o WAL para provar
    /// `Committed => Recoverable`, e persiste `BTreeWalReceipt` (`AC`) + `EVC PASS`.
    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(BTreeWalReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let height = self.tree_height()?;
        let wal_head = Self::verify_wal_chain(&self.wal)?;
        let current_digest = self.state_digest()?;

        let recovered = Self::recover_from_wal(self.config, self.wal.clone())?;
        let recovered_digest = recovered.state_digest()?;
        if recovered_digest != current_digest {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: artifact_id.to_string(),
                detail: "LAB-02 divergência entre estado ativo e estado recuperado do WAL"
                    .to_string(),
            });
        }

        let receipt = BTreeWalReceipt {
            order: self.config.order,
            tree_height: height,
            key_count: self.key_count,
            committed_tx_count: self.committed_tx_count,
            wal_len: self.wal.len(),
            wal_head_hash: wal_head,
            state_digest: current_digest,
            recovery_verified: true,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.f7.btree-wal-receipt+json",
            Self::COMPONENT_ID,
            vec![receipt.wal_head_hash.clone()],
            created_at_utc,
        )?;
        let evc = build_f7_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab02-btree-wal-recovery",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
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
// 2. LAB-04 (F7 / P4) — HTTP Server C11 (c-systems-labs/src/http_server.c)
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

    /// Verifica a integridade dos arquivos-fonte C11 (`http_server.h` e `http_server.c`)
    /// e retorna seu vínculo criptográfico `SHA-256`.
    pub fn verify_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            Self::C11_HEADER_REL,
            Self::C11_SOURCE_REL,
            &[
                "http_parse_request",
                "HTTP_ERR_SMUGGLING",
                "HTTP_ERR_PATH_TRAVERSAL",
            ],
            vec![
                "address".to_string(),
                "undefined".to_string(),
                "thread".to_string(),
            ],
        )
    }

    /// Analisa uma requisição HTTP/1.1 de forma estritamente *fail-closed* em paridade
    /// com `c-systems-labs/src/http_server.c`.
    pub fn parse_request(
        raw: &[u8],
        limits: HttpServerLimits,
    ) -> Result<HttpParsedRequest, UsfError> {
        if raw.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-04 requisição HTTP vazia".to_string(),
            });
        }
        if raw.contains(&0) {
            return Err(UsfError::PolicyDenied {
                detail: "LAB-04 byte NUL rejeitado fail-closed na requisição HTTP".to_string(),
            });
        }

        let header_end = raw
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: "LAB-04 delimitador CRLFCRLF ausente na requisição HTTP".to_string(),
            })?;

        if header_end + 4 > limits.max_header_bytes {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-04 cabeçalhos excedem max_header_bytes ({} > {})",
                    header_end + 4,
                    limits.max_header_bytes
                ),
            });
        }

        let header_bytes = &raw[..header_end];
        let body_bytes = &raw[header_end + 4..];

        // Rejeita CR ou LF isolados (bare LF / bare CR) nos cabeçalhos.
        for (i, &b) in header_bytes.iter().enumerate() {
            if b == b'\r' && header_bytes.get(i + 1) != Some(&b'\n') {
                return Err(UsfError::PolicyDenied {
                    detail: "LAB-04 CR isolado (CRLF inválido) rejeitado fail-closed".to_string(),
                });
            }
            if b == b'\n' && (i == 0 || header_bytes[i - 1] != b'\r') {
                return Err(UsfError::PolicyDenied {
                    detail: "LAB-04 LF isolado (CRLF inválido) rejeitado fail-closed".to_string(),
                });
            }
        }

        let header_str =
            std::str::from_utf8(header_bytes).map_err(|err| UsfError::InvalidUtf8 {
                detail: format!("LAB-04 cabeçalho HTTP não é UTF-8 válido: {err}"),
            })?;

        let mut lines = header_str.split("\r\n");
        let req_line = lines.next().ok_or_else(|| UsfError::SchemaValidation {
            detail: "LAB-04 linha de requisição ausente".to_string(),
        })?;

        if req_line.len() > limits.max_request_line {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-04 linha de requisição excede limite ({} > {})",
                    req_line.len(),
                    limits.max_request_line
                ),
            });
        }

        let parts: Vec<&str> = req_line.split(' ').collect();
        if parts.len() != 3 {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-04 linha de requisição deve conter exatamente METHOD URI VERSION"
                    .to_string(),
            });
        }

        let (method, uri, version) = (parts[0], parts[1], parts[2]);
        if !matches!(
            method,
            "GET" | "POST" | "HEAD" | "PUT" | "DELETE" | "OPTIONS"
        ) {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-04 método HTTP não permitido: '{method}'"),
            });
        }
        if version != "HTTP/1.1" {
            return Err(UsfError::SchemaValidation {
                detail: format!("LAB-04 versão HTTP não suportada: '{version}'"),
            });
        }
        if uri.is_empty()
            || uri.len() > limits.max_uri_len
            || !uri.starts_with('/')
            || uri.bytes().any(|b| b.is_ascii_control() || b == b' ')
        {
            return Err(UsfError::SchemaValidation {
                detail: format!("LAB-04 URI inválida: '{uri}'"),
            });
        }
        let uri_lower = uri.to_ascii_lowercase();
        if uri.contains("..")
            || uri.contains('\\')
            || uri_lower.contains("%2e%2e")
            || uri_lower.contains("%2f..")
            || uri_lower.contains("..%2f")
        {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-04 path traversal rejeitado fail-closed na URI: '{uri}'"),
            });
        }

        let mut headers = BTreeMap::new();
        let mut header_count = 0usize;
        let mut has_content_length = false;
        let mut content_length = 0usize;
        let mut has_transfer_encoding = false;

        for line in lines {
            header_count += 1;
            if header_count > limits.max_headers {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-04 excesso de cabeçalhos ({header_count} > {})",
                        limits.max_headers
                    ),
                });
            }
            if line.starts_with(' ') || line.starts_with('\t') {
                return Err(UsfError::PolicyDenied {
                    detail: "LAB-04 obs-fold em cabeçalho HTTP rejeitado fail-closed".to_string(),
                });
            }
            let (raw_name, raw_val) =
                line.split_once(':')
                    .ok_or_else(|| UsfError::SchemaValidation {
                        detail: format!("LAB-04 cabeçalho malformado sem ':': '{line}'"),
                    })?;
            if raw_name.is_empty()
                || raw_name
                    .bytes()
                    .any(|b| !(b.is_ascii_alphanumeric() || b == b'-' || b == b'_'))
            {
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-04 nome de cabeçalho inválido: '{raw_name}'"),
                });
            }
            let name_lower = raw_name.to_ascii_lowercase();
            let val = raw_val.trim();
            if val.bytes().any(|b| b.is_ascii_control() && b != b'\t') {
                return Err(UsfError::PolicyDenied {
                    detail: format!("LAB-04 caractere de controle no cabeçalho '{raw_name}'"),
                });
            }

            if name_lower == "content-length" {
                if has_content_length {
                    return Err(UsfError::PolicyDenied {
                        detail: "LAB-04 request smuggling: cabeçalho Content-Length duplicado"
                            .to_string(),
                    });
                }
                if val.is_empty() || !val.bytes().all(|b| b.is_ascii_digit()) {
                    return Err(UsfError::SchemaValidation {
                        detail: format!("LAB-04 Content-Length inválido: '{val}'"),
                    });
                }
                content_length = val
                    .parse::<usize>()
                    .map_err(|_| UsfError::SchemaValidation {
                        detail: format!("LAB-04 overflow em Content-Length: '{val}'"),
                    })?;
                if content_length > limits.max_body_bytes {
                    return Err(UsfError::PolicyDenied {
                        detail: format!(
                            "LAB-04 Content-Length excede max_body_bytes ({content_length} > {})",
                            limits.max_body_bytes
                        ),
                    });
                }
                has_content_length = true;
            } else if name_lower == "transfer-encoding" {
                has_transfer_encoding = true;
            }

            headers.insert(name_lower, val.to_string());
        }

        if has_transfer_encoding && has_content_length {
            return Err(UsfError::PolicyDenied {
                detail: "LAB-04 request smuggling: Transfer-Encoding combinado com Content-Length"
                    .to_string(),
            });
        }
        if has_transfer_encoding {
            return Err(UsfError::PolicyDenied {
                detail: "LAB-04 Transfer-Encoding não suportado rejeitado fail-closed".to_string(),
            });
        }

        if body_bytes.len() > limits.max_body_bytes {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-04 corpo HTTP excede max_body_bytes ({} > {})",
                    body_bytes.len(),
                    limits.max_body_bytes
                ),
            });
        }
        if body_bytes.len() != content_length {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-04 divergência entre Content-Length ({content_length}) e corpo recebido ({})",
                    body_bytes.len()
                ),
            });
        }

        Ok(HttpParsedRequest {
            method: method.to_string(),
            uri: uri.to_string(),
            version: version.to_string(),
            headers,
            content_length,
            body_digest: sha256_digest(body_bytes),
        })
    }

    /// Valida a requisição HTTP/1.1 e o artefato C11 real, persistindo `HttpServerC11Receipt`
    /// (`AC`) e `EVC PASS` no `ArtifactStore`.
    pub fn execute_to_store(
        raw_request: &[u8],
        limits: HttpServerLimits,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(HttpServerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding = Self::verify_c11_binding(repo_root)?;
        Self::persist_receipt(
            raw_request,
            limits,
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab04-http-c11-smuggling-guard",
        )
    }

    /// Valida a requisição HTTP/1.1, o artefato C11 real e a evidência criptográfica da
    /// execução dos binários C11 sob sanitizers (`ASan+UBSan`/`TSan`), vinculando os digests
    /// do binário e do relatório ao `AC` e ao `EVC PASS` no `ArtifactStore`.
    #[allow(clippy::too_many_arguments)]
    pub fn execute_to_store_with_sanitizer_evidence(
        raw_request: &[u8],
        limits: HttpServerLimits,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(HttpServerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        Self::persist_receipt(
            raw_request,
            limits,
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab04-http-c11-sanitizers-parity",
        )
    }

    fn persist_receipt(
        raw_request: &[u8],
        limits: HttpServerLimits,
        binding: C11ArtifactBinding,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<(HttpServerC11Receipt, ArtifactContract, EvidenceContract), UsfError> {
        let parsed = Self::parse_request(raw_request, limits)?;
        let request_digest = canonical_struct_digest(&parsed)?;
        let status_code = match (parsed.method.as_str(), parsed.uri.as_str()) {
            ("GET", "/health") | ("POST", "/echo") => 200,
            _ => 404,
        };

        let extra_refs = binding.extra_evidence_digests();
        let mut parent_digests = vec![binding.source_sha256.clone(), binding.header_sha256.clone()];
        parent_digests.extend(extra_refs.iter().cloned());

        let receipt = HttpServerC11Receipt {
            c11_binding: binding,
            method: parsed.method,
            uri: parsed.uri,
            status_code,
            request_digest,
            smuggling_guard_active: true,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.f7.http-c11-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let evc = build_f7_evidence_with_refs(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            check_id,
            ac.content_digest.clone(),
            extra_refs,
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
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
// 3. LAB-21 (F7 / P5) — Network Protocol (Framing/Backpressure Fail-Closed)
// ============================================================================

pub const NET_FRAME_MAGIC: [u8; 4] = *b"AUSF";
pub const NET_FRAME_VERSION: u8 = 1;
pub const NET_FRAME_FLAG_FIN: u8 = 0x01;
pub const NET_FRAME_HEADER_LEN: usize = 50;

/// Estado fechado da máquina de estados do protocolo de rede (`LAB-21`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum NetProtocolState {
    Idle,
    Streaming,
    Backpressured,
    Closed,
    Faulted,
}

/// Limites explícitos de *framing* e *backpressure* do `LAB-21`.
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

/// Frame decodificado e verificado criptograficamente pelo `LAB-21`.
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

/// Recibo determinístico fechado da máquina de estados do `LAB-21`.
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

/// Máquina de estados de protocolo de rede com *framing* e *backpressure* (`LAB-21`).
#[derive(Debug, Clone)]
pub struct Lab21NetProtocol {
    pub(crate) limits: NetProtocolLimits,
    state: NetProtocolState,
    recv_buf: Vec<u8>,
    inflight: VecDeque<DecodedFrame>,
    last_seq_no: Option<u64>,
    frames_decoded: u64,
    frames_acked: u64,
    transcript_digests: Vec<String>,
}

impl Lab21NetProtocol {
    pub const COMPONENT_ID: &'static str = "usf.lab21.net-protocol";
    pub const LAB_ID: &'static str = "LAB-21";

    pub fn new(limits: NetProtocolLimits) -> Result<Self, UsfError> {
        validate_lab_domain(Self::LAB_ID, "Network Protocol")?;
        if limits.max_frame_bytes == 0
            || limits.max_inflight_frames == 0
            || limits.max_buffer_bytes < NET_FRAME_HEADER_LEN
        {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-21 NetProtocolLimits exige limites positivos e max_buffer_bytes >= 50"
                    .to_string(),
            });
        }
        Ok(Self {
            limits,
            state: NetProtocolState::Idle,
            recv_buf: Vec::new(),
            inflight: VecDeque::new(),
            last_seq_no: None,
            frames_decoded: 0,
            frames_acked: 0,
            transcript_digests: Vec::new(),
        })
    }

    pub fn limits(&self) -> NetProtocolLimits {
        self.limits
    }

    pub fn state(&self) -> NetProtocolState {
        self.state
    }

    pub fn inflight_len(&self) -> usize {
        self.inflight.len()
    }

    /// Codifica um frame binário determinístico com cabeçalho de 50 bytes + payload.
    pub fn encode_frame(
        seq_no: u64,
        flags: u8,
        payload: &[u8],
        limits: NetProtocolLimits,
    ) -> Result<Vec<u8>, UsfError> {
        if seq_no == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-21 seq_no deve ser >= 1".to_string(),
            });
        }
        if flags & !NET_FRAME_FLAG_FIN != 0 {
            return Err(UsfError::SchemaValidation {
                detail: format!("LAB-21 flags desconhecidas: 0x{flags:02x}"),
            });
        }
        if payload.len() > limits.max_frame_bytes {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-21 payload ({} bytes) excede max_frame_bytes ({})",
                    payload.len(),
                    limits.max_frame_bytes
                ),
            });
        }
        let payload_len_u32 =
            u32::try_from(payload.len()).map_err(|_| UsfError::ExecutionFailed {
                detail: "LAB-21 overflow no comprimento do frame".to_string(),
            })?;
        let digest_hex = sha256_bytes_hex(payload);
        let digest = hex::decode(&digest_hex).map_err(|err| UsfError::ExecutionFailed {
            detail: format!("LAB-21 erro ao decodificar digest SHA-256: {err}"),
        })?;

        let mut out = Vec::with_capacity(NET_FRAME_HEADER_LEN + payload.len());
        out.extend_from_slice(&NET_FRAME_MAGIC);
        out.push(NET_FRAME_VERSION);
        out.push(flags);
        out.extend_from_slice(&seq_no.to_be_bytes());
        out.extend_from_slice(&payload_len_u32.to_be_bytes());
        out.extend_from_slice(&digest);
        out.extend_from_slice(payload);
        Ok(out)
    }

    /// Alimenta bytes fragmentados (ou múltiplos frames) na máquina de estados *fail-closed*.
    pub fn feed_bytes(&mut self, chunk: &[u8]) -> Result<usize, UsfError> {
        match self.state {
            NetProtocolState::Closed => {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-21 conexão já encerrada (Closed): bytes rejeitados fail-closed"
                        .to_string(),
                });
            }
            NetProtocolState::Faulted => {
                return Err(UsfError::ExecutionFailed {
                    detail: "LAB-21 conexão em estado Faulted: operação bloqueada fail-closed"
                        .to_string(),
                });
            }
            _ => {}
        }

        if self.recv_buf.len().saturating_add(chunk.len()) > self.limits.max_buffer_bytes {
            self.state = NetProtocolState::Backpressured;
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-21 backpressure: buffer excederia max_buffer_bytes ({})",
                    self.limits.max_buffer_bytes
                ),
            });
        }

        self.recv_buf.extend_from_slice(chunk);
        if self.state == NetProtocolState::Idle && !chunk.is_empty() {
            self.state = NetProtocolState::Streaming;
        }

        let mut decoded_now = 0usize;
        while self.recv_buf.len() >= NET_FRAME_HEADER_LEN {
            if self.inflight.len() >= self.limits.max_inflight_frames {
                self.state = NetProtocolState::Backpressured;
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-21 backpressure: limite de frames inflight atingido ({})",
                        self.limits.max_inflight_frames
                    ),
                });
            }

            if self.recv_buf[0..4] != NET_FRAME_MAGIC {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::SchemaValidation {
                    detail: "LAB-21 magic de frame inválido".to_string(),
                });
            }
            let version = self.recv_buf[4];
            if version != NET_FRAME_VERSION {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-21 versão de protocolo não suportada: {version}"),
                });
            }
            let flags = self.recv_buf[5];
            if flags & !NET_FRAME_FLAG_FIN != 0 {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::SchemaValidation {
                    detail: format!("LAB-21 flags de frame desconhecidas: 0x{flags:02x}"),
                });
            }

            let seq_no = u64::from_be_bytes(self.recv_buf[6..14].try_into().unwrap());
            let payload_len =
                u32::from_be_bytes(self.recv_buf[14..18].try_into().unwrap()) as usize;

            if payload_len > self.limits.max_frame_bytes {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "LAB-21 frame excede max_frame_bytes ({payload_len} > {})",
                        self.limits.max_frame_bytes
                    ),
                });
            }

            let total_len = NET_FRAME_HEADER_LEN + payload_len;
            if self.recv_buf.len() < total_len {
                break;
            }

            if seq_no == 0 || self.last_seq_no.is_some_and(|last| seq_no <= last) {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::NonMonotonicSequence {
                    stream_id: Self::COMPONENT_ID.to_string(),
                    last_sequence: self.last_seq_no,
                    received_sequence: seq_no,
                    detail: "LAB-21 seq_no deve ser estritamente monotônico".to_string(),
                });
            }

            let expected_hash_hex = hex::encode(&self.recv_buf[18..50]);
            let payload = self.recv_buf[NET_FRAME_HEADER_LEN..total_len].to_vec();
            let actual_hash_hex = sha256_bytes_hex(&payload);
            if actual_hash_hex != expected_hash_hex {
                self.state = NetProtocolState::Faulted;
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("net-frame-{seq_no}"),
                    detail: "LAB-21 digest SHA-256 do payload diverge do cabeçalho".to_string(),
                });
            }

            self.recv_buf.drain(..total_len);
            let payload_digest = format!("sha256:{actual_hash_hex}");
            self.last_seq_no = Some(seq_no);
            self.frames_decoded += 1;
            self.transcript_digests
                .push(format!("{seq_no}:{payload_digest}"));
            self.inflight.push_back(DecodedFrame {
                version,
                flags,
                seq_no,
                payload_len,
                payload_digest,
                payload,
            });
            decoded_now += 1;

            if flags & NET_FRAME_FLAG_FIN != 0 {
                self.state = NetProtocolState::Closed;
                if !self.recv_buf.is_empty() {
                    self.state = NetProtocolState::Faulted;
                    return Err(UsfError::PolicyDenied {
                        detail: "LAB-21 bytes extras após frame FIN rejeitados fail-closed"
                            .to_string(),
                    });
                }
                break;
            }
        }

        if self.state == NetProtocolState::Streaming
            && self.inflight.len() >= self.limits.max_inflight_frames
        {
            self.state = NetProtocolState::Backpressured;
        }

        Ok(decoded_now)
    }

    /// Consome e confirma (`ACK`) o frame mais antigo da fila *inflight*, liberando crédito
    /// de *backpressure*.
    pub fn pop_and_ack_frame(&mut self) -> Result<Option<DecodedFrame>, UsfError> {
        if self.state == NetProtocolState::Faulted {
            return Err(UsfError::ExecutionFailed {
                detail: "LAB-21 não é permitido consumir frames em estado Faulted".to_string(),
            });
        }
        let frame = self.inflight.pop_front();
        if frame.is_some() {
            self.frames_acked += 1;
            if self.state == NetProtocolState::Backpressured
                && self.inflight.len() < self.limits.max_inflight_frames
                && self.recv_buf.len() < self.limits.max_buffer_bytes
            {
                self.state = NetProtocolState::Streaming;
            }
        }
        Ok(frame)
    }

    /// Persiste o recibo fechado (`NetProtocolReceipt`) + `AC` + `EVC PASS` no `ArtifactStore`.
    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(NetProtocolReceipt, ArtifactContract, EvidenceContract), UsfError> {
        if self.state == NetProtocolState::Faulted {
            return Err(UsfError::ExecutionFailed {
                detail: "LAB-21 não emite EVC PASS em estado Faulted".to_string(),
            });
        }
        let transcript_digest = canonical_struct_digest(&self.transcript_digests)?;
        let receipt = NetProtocolReceipt {
            state: self.state,
            frames_decoded: self.frames_decoded,
            frames_acked: self.frames_acked,
            inflight_frames: self.inflight.len(),
            last_seq_no: self.last_seq_no,
            transcript_digest,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.f7.net-protocol-receipt+json",
            Self::COMPONENT_ID,
            vec![receipt.transcript_digest.clone()],
            created_at_utc,
        )?;
        let evc = build_f7_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab21-net-protocol-framing",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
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
// 4. LAB-24 (F7 / P1) — Memory Allocator C11 (c-systems-labs/src/memory_allocator.c)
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

const ALLOC_CANARY_SEED: u64 = 0xA4C0_5F17_9E37_79B9;

fn serialize_u64_hex<S>(value: &u64, serializer: S) -> Result<S::Ok, S::Error>
where
    S: serde::Serializer,
{
    serializer.serialize_str(&format!("{value:016x}"))
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
struct ArenaBlock {
    offset: usize,
    size: usize,
    is_free: bool,
    #[serde(serialize_with = "serialize_u64_hex")]
    canary: u64,
}

impl ArenaBlock {
    fn expected_canary(offset: usize, size: usize) -> u64 {
        ALLOC_CANARY_SEED ^ (offset as u64).rotate_left(13) ^ (size as u64).rotate_right(7)
    }
}

/// Adaptador e manifesto USF para `LAB-24` (`c-systems-labs/src/memory_allocator.c`).
#[derive(Debug, Clone)]
pub struct Lab24MemoryAllocatorC11 {
    pub(crate) config: AllocatorArenaConfig,
    backing: Vec<u8>,
    blocks: Vec<ArenaBlock>,
    coalesced_merges: usize,
}

impl Lab24MemoryAllocatorC11 {
    pub const COMPONENT_ID: &'static str = "usf.lab24.memory-allocator-c11";
    pub const LAB_ID: &'static str = "LAB-24";
    pub const C11_HEADER_REL: &'static str = "c-systems-labs/include/memory_allocator.h";
    pub const C11_SOURCE_REL: &'static str = "c-systems-labs/src/memory_allocator.c";
    pub const MA_ALIGNMENT: usize = 16;

    pub fn new(config: AllocatorArenaConfig) -> Result<Self, UsfError> {
        if config.alignment < Self::MA_ALIGNMENT || !config.alignment.is_power_of_two() {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "LAB-24 alignment ({}) deve ser potência de 2 >= {}",
                    config.alignment,
                    Self::MA_ALIGNMENT
                ),
            });
        }
        if config.arena_bytes < config.alignment * 2
            || !config.arena_bytes.is_multiple_of(config.alignment)
        {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-24 arena_bytes deve ser múltiplo de alignment e >= 2 * alignment"
                    .to_string(),
            });
        }
        Ok(Self {
            config,
            backing: vec![0u8; config.arena_bytes],
            blocks: vec![ArenaBlock {
                offset: 0,
                size: config.arena_bytes,
                is_free: true,
                canary: ArenaBlock::expected_canary(0, config.arena_bytes),
            }],
            coalesced_merges: 0,
        })
    }

    pub fn config(&self) -> AllocatorArenaConfig {
        self.config
    }

    /// Verifica a integridade dos arquivos-fonte C11 (`memory_allocator.h` e
    /// `memory_allocator.c`) e retorna seu vínculo criptográfico `SHA-256`.
    pub fn verify_c11_binding(repo_root: &Path) -> Result<C11ArtifactBinding, UsfError> {
        verify_c11_binding(
            repo_root,
            Self::C11_HEADER_REL,
            Self::C11_SOURCE_REL,
            &[
                "ma_init",
                "ma_calloc",
                "MA_ERR_DOUBLE_FREE",
                "MA_ERR_OVERFLOW",
            ],
            vec!["address".to_string(), "undefined".to_string()],
        )
    }

    fn align_up(&self, size: usize) -> Result<usize, UsfError> {
        let mask = self.config.alignment - 1;
        size.checked_add(mask)
            .map(|v| v & !mask)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: "LAB-24 overflow de alinhamento na alocação".to_string(),
            })
    }

    /// Aloca `size` bytes alinhados a `config.alignment` com *splitting* determinístico.
    pub fn alloc(&mut self, size: usize) -> Result<usize, UsfError> {
        self.validate()?;
        if size == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-24 tamanho de alocação deve ser > 0".to_string(),
            });
        }
        let aligned = self.align_up(size)?;
        let Some(idx) = self
            .blocks
            .iter()
            .position(|b| b.is_free && b.size >= aligned)
        else {
            return Err(UsfError::ExecutionFailed {
                detail: format!("LAB-24 OOM: sem bloco livre para {aligned} bytes"),
            });
        };

        let offset = self.blocks[idx].offset;
        let orig_size = self.blocks[idx].size;
        let remainder = orig_size - aligned;

        self.blocks[idx].size = aligned;
        self.blocks[idx].is_free = false;
        self.blocks[idx].canary = ArenaBlock::expected_canary(offset, aligned);

        if remainder >= self.config.alignment {
            let rem_offset = offset + aligned;
            self.blocks.insert(
                idx + 1,
                ArenaBlock {
                    offset: rem_offset,
                    size: remainder,
                    is_free: true,
                    canary: ArenaBlock::expected_canary(rem_offset, remainder),
                },
            );
        }

        Ok(offset)
    }

    /// Aloca `count * elem_size` bytes zerados com proteção *fail-closed* contra *overflow*.
    pub fn calloc(&mut self, count: usize, elem_size: usize) -> Result<usize, UsfError> {
        if count == 0 || elem_size == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "LAB-24 calloc exige count > 0 e elem_size > 0".to_string(),
            });
        }
        let total = count
            .checked_mul(elem_size)
            .ok_or_else(|| UsfError::ExecutionFailed {
                detail: format!(
                    "LAB-24 overflow de multiplicação em calloc ({count} * {elem_size})"
                ),
            })?;
        let offset = self.alloc(total)?;
        let aligned = self.align_up(total)?;
        self.backing[offset..offset + aligned].fill(0);
        Ok(offset)
    }

    /// Escreve dados em um bloco alocado verificando limites *fail-closed*.
    pub fn write_slice(&mut self, offset: usize, data: &[u8]) -> Result<(), UsfError> {
        self.validate()?;
        let block = self
            .blocks
            .iter()
            .find(|b| b.offset == offset)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("LAB-24 ponteiro inválido ou interior: offset {offset}"),
            })?;
        if block.is_free {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 use-after-free bloqueado em offset {offset}"),
            });
        }
        if data.len() > block.size {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "LAB-24 buffer overflow bloqueado ({} > {})",
                    data.len(),
                    block.size
                ),
            });
        }
        self.backing[offset..offset + data.len()].copy_from_slice(data);
        Ok(())
    }

    /// Lê os bytes de um bloco alocado ativo.
    pub fn read_slice(&self, offset: usize, len: usize) -> Result<&[u8], UsfError> {
        self.validate()?;
        let block = self
            .blocks
            .iter()
            .find(|b| b.offset == offset)
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: format!("LAB-24 ponteiro inválido: offset {offset}"),
            })?;
        if block.is_free {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 use-after-free bloqueado em offset {offset}"),
            });
        }
        if len > block.size {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 leitura fora dos limites ({len} > {})", block.size),
            });
        }
        Ok(&self.backing[offset..offset + len])
    }

    /// Libera um ponteiro da arena com detecção *fail-closed* de ponteiro inválido,
    /// *double-free*, corrupção de canário e *coalescing* de blocos livres adjacentes.
    pub fn free(&mut self, offset: usize) -> Result<(), UsfError> {
        self.validate()?;
        if offset >= self.config.arena_bytes || !offset.is_multiple_of(self.config.alignment) {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 ponteiro fora da arena ou desalinhado rejeitado: {offset}"),
            });
        }
        let Some(mut idx) = self.blocks.iter().position(|b| b.offset == offset) else {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 ponteiro interior/desconhecido rejeitado: {offset}"),
            });
        };
        if self.blocks[idx].is_free {
            return Err(UsfError::PolicyDenied {
                detail: format!("LAB-24 double-free rejeitado fail-closed em offset {offset}"),
            });
        }

        self.blocks[idx].is_free = true;
        let blk_size = self.blocks[idx].size;
        self.backing[offset..offset + blk_size].fill(0);

        // Coalescing com próximo bloco livre
        if idx + 1 < self.blocks.len() && self.blocks[idx + 1].is_free {
            let next_size = self.blocks[idx + 1].size;
            self.blocks.remove(idx + 1);
            self.blocks[idx].size += next_size;
            self.blocks[idx].canary =
                ArenaBlock::expected_canary(self.blocks[idx].offset, self.blocks[idx].size);
            self.coalesced_merges += 1;
        }
        // Coalescing com bloco anterior livre
        if idx > 0 && self.blocks[idx - 1].is_free {
            let curr_size = self.blocks[idx].size;
            self.blocks.remove(idx);
            idx -= 1;
            self.blocks[idx].size += curr_size;
            self.blocks[idx].canary =
                ArenaBlock::expected_canary(self.blocks[idx].offset, self.blocks[idx].size);
            self.coalesced_merges += 1;
        }

        Ok(())
    }

    /// Injeta corrupção de canário exclusivamente para validação adversarial *fail-closed*.
    pub fn tamper_canary_for_test(&mut self, offset: usize) -> bool {
        if let Some(block) = self.blocks.iter_mut().find(|b| b.offset == offset) {
            block.canary ^= 0xDEAD_BEEF;
            return true;
        }
        false
    }

    /// Valida todos os invariantes estruturais da arena (cobertura contígua, alinhamento,
    /// canários intactos e ausência de blocos livres adjacentes sem *coalescing*).
    pub fn validate(&self) -> Result<(), UsfError> {
        let mut expected_offset = 0usize;
        let mut prev_free = false;
        for block in &self.blocks {
            if block.offset != expected_offset
                || !block.offset.is_multiple_of(self.config.alignment)
                || block.size == 0
                || !block.size.is_multiple_of(self.config.alignment)
            {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: "LAB-24 layout contíguo ou alinhamento da arena corrompido".to_string(),
                });
            }
            if block.canary != ArenaBlock::expected_canary(block.offset, block.size) {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: format!(
                        "LAB-24 corrupção de canário detectada no bloco offset {}",
                        block.offset
                    ),
                });
            }
            if prev_free && block.is_free {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: Self::COMPONENT_ID.to_string(),
                    detail: "LAB-24 blocos livres adjacentes sem coalescing".to_string(),
                });
            }
            prev_free = block.is_free;
            expected_offset += block.size;
        }
        if expected_offset != self.config.arena_bytes {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: Self::COMPONENT_ID.to_string(),
                detail: "LAB-24 soma dos blocos diverge de arena_bytes".to_string(),
            });
        }
        Ok(())
    }

    /// Valida a arena e o artefato C11 real, persistindo `MemoryAllocatorC11Receipt` (`AC`)
    /// e `EVC PASS` no `ArtifactStore`.
    pub fn execute_to_store(
        &self,
        repo_root: &Path,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<
        (
            MemoryAllocatorC11Receipt,
            ArtifactContract,
            EvidenceContract,
        ),
        UsfError,
    > {
        self.validate()?;
        let binding = Self::verify_c11_binding(repo_root)?;
        self.persist_receipt(
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab24-memory-allocator-c11",
        )
    }

    /// Valida a arena, o artefato C11 real e a evidência criptográfica da execução do binário
    /// C11 sob sanitizers (`ASan+UBSan`), vinculando os digests do binário e do relatório ao
    /// `AC` e ao `EVC PASS` no `ArtifactStore`.
    pub fn execute_to_store_with_sanitizer_evidence(
        &self,
        repo_root: &Path,
        sanitizer_evidence: &C11SanitizerEvidence,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<
        (
            MemoryAllocatorC11Receipt,
            ArtifactContract,
            EvidenceContract,
        ),
        UsfError,
    > {
        self.validate()?;
        let binding =
            Self::verify_c11_binding(repo_root)?.with_sanitizer_evidence(sanitizer_evidence)?;
        self.persist_receipt(
            binding,
            store,
            artifact_id,
            created_at_utc,
            "chk-lab24-memory-allocator-c11-sanitizers-parity",
        )
    }

    fn persist_receipt(
        &self,
        binding: C11ArtifactBinding,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
        check_id: &str,
    ) -> Result<
        (
            MemoryAllocatorC11Receipt,
            ArtifactContract,
            EvidenceContract,
        ),
        UsfError,
    > {
        let live_allocations = self.blocks.iter().filter(|b| !b.is_free).count();
        let used_bytes: usize = self
            .blocks
            .iter()
            .filter(|b| !b.is_free)
            .map(|b| b.size)
            .sum();
        let free_bytes: usize = self
            .blocks
            .iter()
            .filter(|b| b.is_free)
            .map(|b| b.size)
            .sum();
        let free_blocks = self.blocks.iter().filter(|b| b.is_free).count();
        let state_digest = canonical_struct_digest(&self.blocks)?;

        let extra_refs = binding.extra_evidence_digests();
        let mut parent_digests = vec![binding.source_sha256.clone(), binding.header_sha256.clone()];
        parent_digests.extend(extra_refs.iter().cloned());

        let receipt = MemoryAllocatorC11Receipt {
            c11_binding: binding,
            arena_bytes: self.config.arena_bytes,
            alignment: self.config.alignment,
            live_allocations,
            used_bytes,
            free_bytes,
            free_blocks,
            coalesced_merges: self.coalesced_merges,
            canary_intact: true,
            state_digest,
        };
        let canonical = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            canonical.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/vnd.usf.f7.memory-allocator-c11-receipt+json",
            Self::COMPONENT_ID,
            parent_digests,
            created_at_utc,
        )?;
        let evc = build_f7_evidence_with_refs(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            check_id,
            ac.content_digest.clone(),
            extra_refs,
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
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
