//! Fase F8 — Bloco `F8` (`15 -> 20/25` laboratórios: `LAB-09`, `LAB-10` + `USF-I10`,
//! `LAB-11`, `LAB-23` e `LAB-25`).
//!
//! Integra 5 laboratórios determinísticos *fail-closed* a `LabManifest`,
//! `UniversalComponentContract`, `PortContract`, `PolicyEngine`, `ExecutionBroker`,
//! `FhsMountPolicy` e `ArtifactStore`:
//!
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

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_struct_digest, canonicalize_struct, sha256_bytes_hex, sha256_digest,
};
use crate::contracts::{
    ArtifactContract, BootMountMode, CanonicalizationMode, DevMountMode, EpistemicClaim,
    EtcMountMode, EvidenceContract, EvidenceScope, EvidenceVerdict, ExecutionScope, FhsMountPolicy,
    HomeMountMode, LabManifest, OptMountMode, Plane, PortContract, PortDirection, RootMountMode,
    RuntimeCycleSpec, TmpMountMode, TransportBinding, TrustZone, UniversalComponentContract,
    UsfError, VarMountMode, FHS_DEV_MINIMAL_ALLOWLIST, SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1,
    SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::store::ArtifactStore;

#[allow(unused_imports)]
pub use crate::labs_f8_crypto::*;
#[allow(unused_imports)]
pub use crate::labs_f8_runtime::*;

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

#[derive(Serialize)]
struct BlockHeaderPreimage<'a> {
    height: u64,
    prev_hash: &'a str,
    merkle_root: &'a str,
    timestamp_utc: &'a str,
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

fn blockchain_genesis_prev_hash() -> String {
    sha256_digest(b"usf.lab09.genesis.prev.v1")
}

fn validate_blockchain_config(config: BlockchainConfig) -> Result<(), UsfError> {
    if config.max_block_txs == 0
        || config.max_block_bytes < 64
        || config.max_tx_payload_bytes == 0
        || config.max_chain_height == 0
    {
        return Err(UsfError::SchemaValidation {
            detail:
                "BlockchainConfig inválido: limites devem ser positivos e max_block_bytes >= 64"
                    .to_string(),
        });
    }
    Ok(())
}

fn validate_blockchain_tx(tx: &BlockchainTx, config: BlockchainConfig) -> Result<(), UsfError> {
    if tx.tx_id.trim().is_empty() || tx.sender.trim().is_empty() || tx.recipient.trim().is_empty() {
        return Err(UsfError::SchemaValidation {
            detail: "BlockchainTx exige tx_id, sender e recipient não vazios".to_string(),
        });
    }
    if tx.payload.len() > config.max_tx_payload_bytes {
        return Err(UsfError::ResourceBudgetExceeded {
            zone: TrustZone::Z2,
            detail: format!(
                "payload da transação '{}' excede max_tx_payload_bytes ({} > {})",
                tx.tx_id,
                tx.payload.len(),
                config.max_tx_payload_bytes
            ),
        });
    }
    Ok(())
}

fn compute_block_hash(
    height: u64,
    prev_hash: &str,
    merkle_root: &str,
    timestamp_utc: &str,
) -> Result<String, UsfError> {
    canonical_struct_digest(&BlockHeaderPreimage {
        height,
        prev_hash,
        merkle_root,
        timestamp_utc,
    })
}

/// Laboratório `LAB-09`: cadeia de blocos determinística com Merkle e verificação *fail-closed*.
#[derive(Debug, Clone)]
pub struct Lab09Blockchain {
    config: BlockchainConfig,
    blocks: Vec<Block>,
}

impl Lab09Blockchain {
    pub const LAB_ID: &'static str = "LAB-09";
    pub const COMPONENT_ID: &'static str = "usf.lab09.blockchain";

    pub fn new(config: BlockchainConfig, genesis_timestamp_utc: &str) -> Result<Self, UsfError> {
        validate_blockchain_config(config)?;
        if genesis_timestamp_utc.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "genesis_timestamp_utc não pode ser vazio".to_string(),
            });
        }
        let prev_hash = blockchain_genesis_prev_hash();
        let merkle_root = Self::compute_merkle_root(&[])?;
        let block_hash = compute_block_hash(0, &prev_hash, &merkle_root, genesis_timestamp_utc)?;
        let genesis = Block {
            height: 0,
            prev_hash,
            merkle_root,
            transactions: Vec::new(),
            timestamp_utc: genesis_timestamp_utc.to_string(),
            block_hash,
        };
        Ok(Self {
            config,
            blocks: vec![genesis],
        })
    }

    pub fn compute_merkle_root(transactions: &[BlockchainTx]) -> Result<String, UsfError> {
        if transactions.is_empty() {
            return Ok(sha256_digest(b"usf.lab09.merkle.empty.v1"));
        }
        let mut level: Vec<String> = Vec::with_capacity(transactions.len());
        for tx in transactions {
            let tx_digest = canonical_struct_digest(tx)?;
            level.push(sha256_digest(format!("leaf:{tx_digest}").as_bytes()));
        }
        while level.len() > 1 {
            let mut next = Vec::with_capacity(level.len().div_ceil(2));
            let mut idx = 0;
            while idx < level.len() {
                let left = &level[idx];
                let right = level.get(idx + 1).unwrap_or(left);
                next.push(sha256_digest(format!("node:{left}:{right}").as_bytes()));
                idx += 2;
            }
            level = next;
        }
        Ok(level.pop().expect("árvore de Merkle não vazia possui raiz"))
    }

    pub fn append_block(
        &mut self,
        transactions: Vec<BlockchainTx>,
        timestamp_utc: &str,
    ) -> Result<Block, UsfError> {
        if timestamp_utc.trim().is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "timestamp_utc do bloco não pode ser vazio".to_string(),
            });
        }
        if self.blocks.len() >= self.config.max_chain_height {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "altura máxima da cadeia atingida ({})",
                    self.config.max_chain_height
                ),
            });
        }
        if transactions.len() > self.config.max_block_txs {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "bloco excede max_block_txs ({} > {})",
                    transactions.len(),
                    self.config.max_block_txs
                ),
            });
        }
        for tx in &transactions {
            validate_blockchain_tx(tx, self.config)?;
        }

        let prev = self
            .blocks
            .last()
            .expect("cadeia inicializada sempre contém bloco gênese");
        let height = prev.height + 1;
        let prev_hash = prev.block_hash.clone();
        let merkle_root = Self::compute_merkle_root(&transactions)?;
        let block_hash = compute_block_hash(height, &prev_hash, &merkle_root, timestamp_utc)?;
        let block = Block {
            height,
            prev_hash,
            merkle_root,
            transactions,
            timestamp_utc: timestamp_utc.to_string(),
            block_hash,
        };

        let serialized_len = canonicalize_struct(&block)?.len();
        if serialized_len > self.config.max_block_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "tamanho serializado do bloco excede max_block_bytes ({serialized_len} > {})",
                    self.config.max_block_bytes
                ),
            });
        }

        self.blocks.push(block.clone());
        Ok(block)
    }

    pub fn verify_chain(blocks: &[Block], config: BlockchainConfig) -> Result<(), UsfError> {
        validate_blockchain_config(config)?;
        if blocks.is_empty() {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: Self::COMPONENT_ID.to_string(),
                detail: "cadeia de blocos vazia rejeitada fail-closed".to_string(),
            });
        }
        if blocks.len() > config.max_chain_height {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "cadeia excede max_chain_height ({} > {})",
                    blocks.len(),
                    config.max_chain_height
                ),
            });
        }

        let mut expected_prev = blockchain_genesis_prev_hash();
        for (idx, block) in blocks.iter().enumerate() {
            let expected_height = idx as u64;
            if block.height != expected_height {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("block-{idx}"),
                    detail: format!(
                        "altura divergente: esperado {expected_height}, encontrado {}",
                        block.height
                    ),
                });
            }
            if block.prev_hash != expected_prev {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("block-{idx}"),
                    detail: format!(
                        "prev_hash divergente no bloco {idx}: esperado '{expected_prev}', encontrado '{}'",
                        block.prev_hash
                    ),
                });
            }
            if block.transactions.len() > config.max_block_txs {
                return Err(UsfError::ResourceBudgetExceeded {
                    zone: TrustZone::Z2,
                    detail: format!(
                        "bloco {idx} excede max_block_txs ({} > {})",
                        block.transactions.len(),
                        config.max_block_txs
                    ),
                });
            }
            for tx in &block.transactions {
                validate_blockchain_tx(tx, config)?;
            }
            if idx > 0 {
                let serialized_len = canonicalize_struct(block)?.len();
                if serialized_len > config.max_block_bytes {
                    return Err(UsfError::ResourceBudgetExceeded {
                        zone: TrustZone::Z2,
                        detail: format!(
                            "bloco {idx} excede max_block_bytes ({serialized_len} > {})",
                            config.max_block_bytes
                        ),
                    });
                }
            }
            let recomputed_merkle = Self::compute_merkle_root(&block.transactions)?;
            if recomputed_merkle != block.merkle_root {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("block-{idx}"),
                    detail: format!(
                        "raiz de Merkle adulterada no bloco {idx}: esperado '{recomputed_merkle}', encontrado '{}'",
                        block.merkle_root
                    ),
                });
            }
            let recomputed_hash = compute_block_hash(
                block.height,
                &block.prev_hash,
                &block.merkle_root,
                &block.timestamp_utc,
            )?;
            if recomputed_hash != block.block_hash {
                return Err(UsfError::ArtifactIntegrity {
                    artifact_id: format!("block-{idx}"),
                    detail: format!(
                        "block_hash adulterado no bloco {idx}: esperado '{recomputed_hash}', encontrado '{}'",
                        block.block_hash
                    ),
                });
            }
            expected_prev = block.block_hash.clone();
        }
        Ok(())
    }

    pub fn blocks(&self) -> &[Block] {
        &self.blocks
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(BlockchainReceipt, ArtifactContract, EvidenceContract), UsfError> {
        Self::verify_chain(&self.blocks, self.config)?;
        let genesis = self
            .blocks
            .first()
            .expect("cadeia verificada contém bloco gênese");
        let tip = self
            .blocks
            .last()
            .expect("cadeia verificada contém bloco de ponta");
        let total_transactions = self.blocks.iter().map(|b| b.transactions.len()).sum();
        let receipt = BlockchainReceipt {
            chain_height: tip.height,
            total_transactions,
            genesis_hash: genesis.block_hash.clone(),
            tip_hash: tip.block_hash.clone(),
            tip_merkle_root: tip.merkle_root.clone(),
            integrity_verified: true,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f8_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab09-blockchain-merkle-integrity",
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

fn enforce_lab10_scope(scope: ExecutionScope) -> Result<(), UsfError> {
    if scope == ExecutionScope::Production {
        return Err(UsfError::Lab10ProductionDenied {
            detail: "LAB-10 é primitiva estritamente educacional e é bloqueado fail-closed em ExecutionScope::Production (USF-I10)".to_string(),
        });
    }
    Ok(())
}

fn derive_educational_keystream(
    key: &[u8],
    nonce: &[u8],
    rounds: u8,
    len: usize,
) -> Result<Vec<u8>, UsfError> {
    let mut out = Vec::with_capacity(len);
    let mut block_counter: u64 = 0;
    while out.len() < len {
        let mut seed = Vec::with_capacity(64 + nonce.len() + key.len());
        seed.extend_from_slice(b"usf.lab10.edu-keystream.v1:");
        seed.push(rounds);
        seed.extend_from_slice(&block_counter.to_le_bytes());
        seed.extend_from_slice(nonce);
        seed.extend_from_slice(key);
        let mut state_hex = sha256_bytes_hex(&seed);
        for round in 0..rounds {
            let mut round_buf = Vec::with_capacity(state_hex.len() + key.len() + 16);
            round_buf.extend_from_slice(state_hex.as_bytes());
            round_buf.push(b':');
            round_buf.push(round);
            round_buf.extend_from_slice(key);
            state_hex = sha256_bytes_hex(&round_buf);
        }
        let block_bytes = hex::decode(&state_hex).map_err(|err| UsfError::ExecutionFailed {
            detail: format!("falha interna ao decodificar digest SHA-256: {err}"),
        })?;
        let remaining = len - out.len();
        out.extend_from_slice(&block_bytes[..remaining.min(block_bytes.len())]);
        block_counter += 1;
    }
    Ok(out)
}

fn compute_educational_mac(
    algorithm_id: &str,
    rounds: u8,
    nonce_hex: &str,
    ciphertext_hex: &str,
    key: &[u8],
) -> String {
    let key_digest = sha256_bytes_hex(key);
    sha256_digest(
        format!(
            "usf.lab10.mac.v1:{algorithm_id}:{rounds}:{nonce_hex}:{ciphertext_hex}:{key_digest}"
        )
        .as_bytes(),
    )
}

/// Laboratório `LAB-10`: primitiva criptográfica estritamente educacional sob bloqueio `USF-I10`.
#[derive(Debug, Clone)]
pub struct Lab10EducationalCipher {
    config: EducationalCipherConfig,
}

impl Lab10EducationalCipher {
    pub const LAB_ID: &'static str = "LAB-10";
    pub const COMPONENT_ID: &'static str = "usf.lab10.educational-cipher";

    pub fn new(config: EducationalCipherConfig) -> Result<Self, UsfError> {
        if config.rounds == 0
            || config.rounds > 16
            || config.max_plaintext_bytes == 0
            || config.key_min_bytes < 16
            || config.nonce_bytes < 12
        {
            return Err(UsfError::SchemaValidation {
                detail: "EducationalCipherConfig inválido: rounds em 1..=16, key_min_bytes >= 16 e nonce_bytes >= 12".to_string(),
            });
        }
        Ok(Self { config })
    }

    pub fn encrypt(
        &self,
        scope: ExecutionScope,
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
    ) -> Result<EducationalCipherEnvelope, UsfError> {
        enforce_lab10_scope(scope)?;
        if key.len() < self.config.key_min_bytes {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "chave educacional curta demais ({} < {})",
                    key.len(),
                    self.config.key_min_bytes
                ),
            });
        }
        if nonce.len() != self.config.nonce_bytes {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "nonce inválido ({} != {})",
                    nonce.len(),
                    self.config.nonce_bytes
                ),
            });
        }
        if plaintext.is_empty() || plaintext.len() > self.config.max_plaintext_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "plaintext fora dos limites ({} bytes, máx {})",
                    plaintext.len(),
                    self.config.max_plaintext_bytes
                ),
            });
        }

        let keystream =
            derive_educational_keystream(key, nonce, self.config.rounds, plaintext.len())?;
        let ciphertext: Vec<u8> = plaintext
            .iter()
            .zip(keystream.iter())
            .map(|(p, k)| p ^ k)
            .collect();
        let nonce_hex = hex::encode(nonce);
        let ciphertext_hex = hex::encode(&ciphertext);
        let mac_sha256 = compute_educational_mac(
            LAB10_EDUCATIONAL_ALGORITHM_ID,
            self.config.rounds,
            &nonce_hex,
            &ciphertext_hex,
            key,
        );

        Ok(EducationalCipherEnvelope {
            algorithm_id: LAB10_EDUCATIONAL_ALGORITHM_ID.to_string(),
            educational_only: true,
            rounds: self.config.rounds,
            nonce_hex,
            ciphertext_hex,
            mac_sha256,
        })
    }

    pub fn decrypt(
        &self,
        scope: ExecutionScope,
        key: &[u8],
        envelope: &EducationalCipherEnvelope,
    ) -> Result<Vec<u8>, UsfError> {
        enforce_lab10_scope(scope)?;
        if !envelope.educational_only {
            return Err(UsfError::Lab10ProductionDenied {
                detail:
                    "envelope LAB-10 com educational_only == false rejeitado fail-closed (USF-I10)"
                        .to_string(),
            });
        }
        if envelope.algorithm_id != LAB10_EDUCATIONAL_ALGORITHM_ID {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "algorithm_id inesperado em envelope LAB-10: '{}'",
                    envelope.algorithm_id
                ),
            });
        }
        if envelope.rounds != self.config.rounds {
            return Err(UsfError::SchemaValidation {
                detail: format!(
                    "rounds divergente no envelope LAB-10: esperado {}, encontrado {}",
                    self.config.rounds, envelope.rounds
                ),
            });
        }
        if key.len() < self.config.key_min_bytes {
            return Err(UsfError::SchemaValidation {
                detail: "chave educacional abaixo do mínimo configurado".to_string(),
            });
        }

        let expected_mac = compute_educational_mac(
            &envelope.algorithm_id,
            envelope.rounds,
            &envelope.nonce_hex,
            &envelope.ciphertext_hex,
            key,
        );
        if expected_mac != envelope.mac_sha256 {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: Self::COMPONENT_ID.to_string(),
                detail: "MAC SHA-256 do envelope educacional adulterado ou chave inválida"
                    .to_string(),
            });
        }

        let nonce = hex::decode(&envelope.nonce_hex).map_err(|err| UsfError::SchemaValidation {
            detail: format!("nonce_hex inválido: {err}"),
        })?;
        if nonce.len() != self.config.nonce_bytes {
            return Err(UsfError::SchemaValidation {
                detail: "comprimento do nonce decodificado diverge da configuração".to_string(),
            });
        }
        let ciphertext =
            hex::decode(&envelope.ciphertext_hex).map_err(|err| UsfError::SchemaValidation {
                detail: format!("ciphertext_hex inválido: {err}"),
            })?;
        if ciphertext.is_empty() || ciphertext.len() > self.config.max_plaintext_bytes {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: "ciphertext fora dos limites configurados".to_string(),
            });
        }

        let keystream =
            derive_educational_keystream(key, &nonce, envelope.rounds, ciphertext.len())?;
        Ok(ciphertext
            .iter()
            .zip(keystream.iter())
            .map(|(c, k)| c ^ k)
            .collect())
    }

    #[allow(clippy::too_many_arguments)]
    pub fn execute_to_store(
        &self,
        scope: ExecutionScope,
        key: &[u8],
        nonce: &[u8],
        plaintext: &[u8],
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(EducationalCipherReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let envelope = self.encrypt(scope, key, nonce, plaintext)?;
        let recovered = self.decrypt(scope, key, &envelope)?;
        if recovered != plaintext {
            return Err(UsfError::ArtifactIntegrity {
                artifact_id: artifact_id.to_string(),
                detail: "falha na verificação de roundtrip da cifra educacional LAB-10".to_string(),
            });
        }
        let ciphertext_bytes =
            hex::decode(&envelope.ciphertext_hex).map_err(|err| UsfError::ExecutionFailed {
                detail: format!("erro ao decodificar ciphertext_hex: {err}"),
            })?;
        let receipt = EducationalCipherReceipt {
            algorithm_id: envelope.algorithm_id,
            educational_only: true,
            production_crypto_allowed: false,
            rounds: self.config.rounds,
            plaintext_len: plaintext.len(),
            ciphertext_len: ciphertext_bytes.len(),
            ciphertext_digest: sha256_digest(&ciphertext_bytes),
            roundtrip_verified: true,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f8_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab10-educational-cipher-usf-i10",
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

#[derive(Serialize)]
struct CpuStatePreimage<'a> {
    cycles_executed: u64,
    pc: usize,
    halted: bool,
    registers: [u64; 8],
    memory_digest: &'a str,
}

fn check_reg(idx: u8) -> Result<usize, UsfError> {
    if idx >= 8 {
        return Err(UsfError::SchemaValidation {
            detail: format!("registrador inválido R{idx}: ISA suporta apenas R0..R7"),
        });
    }
    Ok(usize::from(idx))
}

/// Laboratório `LAB-11`: emulador determinístico de registradores/ISA com proteção de memória.
#[derive(Debug, Clone)]
pub struct Lab11CpuEmulator {
    config: CpuEmulatorConfig,
    registers: [u64; 8],
    memory: Vec<u8>,
    pc: usize,
    cycles_executed: u64,
    zero_flag: bool,
    halted: bool,
}

impl Lab11CpuEmulator {
    pub const LAB_ID: &'static str = "LAB-11";
    pub const COMPONENT_ID: &'static str = "usf.lab11.cpu-emulator";

    pub fn new(config: CpuEmulatorConfig) -> Result<Self, UsfError> {
        if config.memory_size < 64
            || config.memory_size > 65_536
            || config.max_cycles == 0
            || config.max_program_len == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "CpuEmulatorConfig inválido: memory_size em 64..=65536 e limites > 0"
                    .to_string(),
            });
        }
        Ok(Self {
            config,
            registers: [0; 8],
            memory: vec![0; config.memory_size],
            pc: 0,
            cycles_executed: 0,
            zero_flag: false,
            halted: false,
        })
    }

    pub fn decode_bytecode(bytecode: &[u8]) -> Result<Vec<CpuInstruction>, UsfError> {
        if bytecode.is_empty() || !bytecode.len().is_multiple_of(4) {
            return Err(UsfError::SchemaValidation {
                detail: "bytecode LAB-11 deve ser não vazio e múltiplo de 4 bytes".to_string(),
            });
        }
        let mut program = Vec::with_capacity(bytecode.len() / 4);
        for chunk in bytecode.chunks_exact(4) {
            let instr = match chunk[0] {
                0x00 => CpuInstruction::Nop,
                0x01 => CpuInstruction::LoadImm {
                    rd: chunk[1],
                    imm: u64::from(chunk[3]),
                },
                0x02 => CpuInstruction::Add {
                    rd: chunk[1],
                    rs: chunk[2],
                },
                0x03 => CpuInstruction::Sub {
                    rd: chunk[1],
                    rs: chunk[2],
                },
                0x04 => CpuInstruction::LoadMem {
                    rd: chunk[1],
                    addr_reg: chunk[2],
                },
                0x05 => CpuInstruction::StoreMem {
                    rs: chunk[1],
                    addr_reg: chunk[2],
                },
                0x06 => CpuInstruction::Jmp {
                    target: usize::from(chunk[3]),
                },
                0x07 => CpuInstruction::Jz {
                    target: usize::from(chunk[3]),
                },
                0xFF => CpuInstruction::Halt,
                invalid => {
                    return Err(UsfError::ExecutionFailed {
                        detail: format!("opcode inválido 0x{invalid:02x} rejeitado fail-closed"),
                    });
                }
            };
            program.push(instr);
        }
        Ok(program)
    }

    pub fn load_and_run(&mut self, program: &[CpuInstruction]) -> Result<u64, UsfError> {
        if program.is_empty() || program.len() > self.config.max_program_len {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "programa fora dos limites ({} instruções, máx {})",
                    program.len(),
                    self.config.max_program_len
                ),
            });
        }

        self.registers = [0; 8];
        self.memory.fill(0);
        self.pc = 0;
        self.cycles_executed = 0;
        self.zero_flag = false;
        self.halted = false;

        while !self.halted {
            if self.cycles_executed >= self.config.max_cycles {
                return Err(UsfError::ResourceBudgetExceeded {
                    zone: TrustZone::Z2,
                    detail: format!(
                        "orçamento de ciclos excedido ({} >= {})",
                        self.cycles_executed, self.config.max_cycles
                    ),
                });
            }
            let Some(&instr) = program.get(self.pc) else {
                return Err(UsfError::ExecutionFailed {
                    detail: format!(
                        "PC ({}) atingiu fim do programa sem instrução HALT",
                        self.pc
                    ),
                });
            };
            self.cycles_executed += 1;

            match instr {
                CpuInstruction::Nop => {
                    self.pc += 1;
                }
                CpuInstruction::LoadImm { rd, imm } => {
                    let r = check_reg(rd)?;
                    self.registers[r] = imm;
                    self.zero_flag = imm == 0;
                    self.pc += 1;
                }
                CpuInstruction::Add { rd, rs } => {
                    let d = check_reg(rd)?;
                    let s = check_reg(rs)?;
                    let val = self.registers[d].wrapping_add(self.registers[s]);
                    self.registers[d] = val;
                    self.zero_flag = val == 0;
                    self.pc += 1;
                }
                CpuInstruction::Sub { rd, rs } => {
                    let d = check_reg(rd)?;
                    let s = check_reg(rs)?;
                    let val = self.registers[d].wrapping_sub(self.registers[s]);
                    self.registers[d] = val;
                    self.zero_flag = val == 0;
                    self.pc += 1;
                }
                CpuInstruction::LoadMem { rd, addr_reg } => {
                    let d = check_reg(rd)?;
                    let a = check_reg(addr_reg)?;
                    let addr =
                        usize::try_from(self.registers[a]).map_err(|_| UsfError::PolicyDenied {
                            detail: "endereço de memória de guest excede espaço endereçável"
                                .to_string(),
                        })?;
                    let val = self.read_guest_u64(addr)?;
                    self.registers[d] = val;
                    self.zero_flag = val == 0;
                    self.pc += 1;
                }
                CpuInstruction::StoreMem { rs, addr_reg } => {
                    let s = check_reg(rs)?;
                    let a = check_reg(addr_reg)?;
                    let addr =
                        usize::try_from(self.registers[a]).map_err(|_| UsfError::PolicyDenied {
                            detail: "endereço de memória de guest excede espaço endereçável"
                                .to_string(),
                        })?;
                    let end = addr.checked_add(8).ok_or_else(|| UsfError::PolicyDenied {
                        detail: "overflow de endereço na escrita de memória de guest".to_string(),
                    })?;
                    if end > self.memory.len() {
                        return Err(UsfError::PolicyDenied {
                            detail: format!(
                                "escrita fora dos limites da memória de guest ([{addr}..{end}] > {})",
                                self.memory.len()
                            ),
                        });
                    }
                    self.memory[addr..end].copy_from_slice(&self.registers[s].to_le_bytes());
                    self.pc += 1;
                }
                CpuInstruction::Jmp { target } => {
                    if target >= program.len() {
                        return Err(UsfError::PolicyDenied {
                            detail: format!(
                                "salto JMP fora dos limites do programa ({target} >= {})",
                                program.len()
                            ),
                        });
                    }
                    self.pc = target;
                }
                CpuInstruction::Jz { target } => {
                    if self.zero_flag {
                        if target >= program.len() {
                            return Err(UsfError::PolicyDenied {
                                detail: format!(
                                    "salto JZ fora dos limites do programa ({target} >= {})",
                                    program.len()
                                ),
                            });
                        }
                        self.pc = target;
                    } else {
                        self.pc += 1;
                    }
                }
                CpuInstruction::Halt => {
                    self.halted = true;
                }
            }
        }

        Ok(self.cycles_executed)
    }

    pub fn run_bytecode(&mut self, bytecode: &[u8]) -> Result<u64, UsfError> {
        let program = Self::decode_bytecode(bytecode)?;
        self.load_and_run(&program)
    }

    pub fn registers(&self) -> &[u64; 8] {
        &self.registers
    }

    pub fn read_guest_u64(&self, addr: usize) -> Result<u64, UsfError> {
        let end = addr.checked_add(8).ok_or_else(|| UsfError::PolicyDenied {
            detail: "overflow de endereço na leitura de memória de guest".to_string(),
        })?;
        if end > self.memory.len() {
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "leitura fora dos limites da memória de guest ([{addr}..{end}] > {})",
                    self.memory.len()
                ),
            });
        }
        let mut buf = [0u8; 8];
        buf.copy_from_slice(&self.memory[addr..end]);
        Ok(u64::from_le_bytes(buf))
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(CpuEmulatorReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let memory_digest = sha256_digest(&self.memory);
        let state_digest = canonical_struct_digest(&CpuStatePreimage {
            cycles_executed: self.cycles_executed,
            pc: self.pc,
            halted: self.halted,
            registers: self.registers,
            memory_digest: &memory_digest,
        })?;
        let receipt = CpuEmulatorReceipt {
            cycles_executed: self.cycles_executed,
            max_cycles: self.config.max_cycles,
            pc: self.pc,
            halted: self.halted,
            registers: self.registers,
            memory_size: self.memory.len(),
            memory_digest,
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f8_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab11-cpu-emulator-bounds",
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

#[derive(Serialize)]
struct ScheduleDigestPreimage<'a> {
    policy: SchedulerPolicy,
    quantum_ticks: u64,
    total_ticks: u64,
    dispatch_order: &'a [String],
    metrics: &'a [TaskScheduleMetrics],
}

#[derive(Debug, Clone)]
struct RuntimeTask {
    spec: ScheduledTaskSpec,
    order: usize,
    remaining: u64,
    start_tick: Option<u64>,
    finish_tick: Option<u64>,
    effective_priority: u8,
    wait_since_run: u64,
    aging_promotions: u64,
    enqueued: bool,
}

/// Laboratório `LAB-23`: escalonador determinístico com *aging* anti-starvation.
#[derive(Debug, Clone)]
pub struct Lab23Scheduler {
    config: SchedulerConfig,
    tasks: Vec<ScheduledTaskSpec>,
    seen_ids: BTreeSet<String>,
}

impl Lab23Scheduler {
    pub const LAB_ID: &'static str = "LAB-23";
    pub const COMPONENT_ID: &'static str = "usf.lab23.scheduler";

    pub fn new(config: SchedulerConfig) -> Result<Self, UsfError> {
        if config.max_quantum_ticks == 0
            || config.quantum_ticks == 0
            || config.quantum_ticks > config.max_quantum_ticks
            || config.max_queue_len == 0
            || config.max_total_ticks == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "SchedulerConfig inválido: quantum_ticks deve estar em 1..=max_quantum_ticks e limites > 0".to_string(),
            });
        }
        if config.policy == SchedulerPolicy::PriorityWithAging && config.aging_threshold_ticks == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "PriorityWithAging exige aging_threshold_ticks >= 1".to_string(),
            });
        }
        Ok(Self {
            config,
            tasks: Vec::new(),
            seen_ids: BTreeSet::new(),
        })
    }

    pub fn enqueue_task(&mut self, task: ScheduledTaskSpec) -> Result<(), UsfError> {
        if task.task_id.trim().is_empty() || task.burst_ticks == 0 {
            return Err(UsfError::SchemaValidation {
                detail: "ScheduledTaskSpec exige task_id não vazio e burst_ticks >= 1".to_string(),
            });
        }
        if self.tasks.len() >= self.config.max_queue_len {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "fila de tarefas atingiu max_queue_len ({})",
                    self.config.max_queue_len
                ),
            });
        }
        if !self.seen_ids.insert(task.task_id.clone()) {
            return Err(UsfError::SchemaValidation {
                detail: format!("task_id duplicado rejeitado: '{}'", task.task_id),
            });
        }
        self.tasks.push(task);
        Ok(())
    }

    pub fn run_to_completion(&mut self) -> Result<SchedulerReceipt, UsfError> {
        if self.tasks.is_empty() {
            return Err(UsfError::SchemaValidation {
                detail: "escalonador sem tarefas enfileiradas".to_string(),
            });
        }

        let mut rt: Vec<RuntimeTask> = self
            .tasks
            .iter()
            .enumerate()
            .map(|(order, spec)| RuntimeTask {
                spec: spec.clone(),
                order,
                remaining: spec.burst_ticks,
                start_tick: None,
                finish_tick: None,
                effective_priority: spec.base_priority,
                wait_since_run: 0,
                aging_promotions: 0,
                enqueued: false,
            })
            .collect();

        let mut ready_fifo: VecDeque<usize> = VecDeque::new();
        let mut ready_prio: Vec<usize> = Vec::new();
        let mut dispatch_order: Vec<String> = Vec::new();
        let mut current_tick: u64 = 0;
        let mut completed: usize = 0;
        let total_tasks = rt.len();

        let enqueue_arrivals = |now: u64,
                                rt: &mut [RuntimeTask],
                                ready_fifo: &mut VecDeque<usize>,
                                ready_prio: &mut Vec<usize>,
                                policy: SchedulerPolicy| {
            let mut arrived: Vec<usize> = rt
                .iter()
                .enumerate()
                .filter(|(_, t)| !t.enqueued && t.spec.arrival_tick <= now)
                .map(|(idx, _)| idx)
                .collect();
            arrived.sort_by_key(|&i| (rt[i].spec.arrival_tick, rt[i].order));
            for idx in arrived {
                rt[idx].enqueued = true;
                match policy {
                    SchedulerPolicy::Fifo | SchedulerPolicy::RoundRobin => {
                        ready_fifo.push_back(idx);
                    }
                    SchedulerPolicy::PriorityWithAging => {
                        ready_prio.push(idx);
                    }
                }
            }
        };

        while completed < total_tasks {
            enqueue_arrivals(
                current_tick,
                &mut rt,
                &mut ready_fifo,
                &mut ready_prio,
                self.config.policy,
            );

            let has_ready = match self.config.policy {
                SchedulerPolicy::Fifo | SchedulerPolicy::RoundRobin => !ready_fifo.is_empty(),
                SchedulerPolicy::PriorityWithAging => !ready_prio.is_empty(),
            };
            if !has_ready {
                if let Some(next_arrival) = rt
                    .iter()
                    .filter(|t| !t.enqueued)
                    .map(|t| t.spec.arrival_tick)
                    .min()
                {
                    current_tick = next_arrival;
                    if current_tick > self.config.max_total_ticks {
                        return Err(UsfError::ResourceBudgetExceeded {
                            zone: TrustZone::Z2,
                            detail: "simulação excedeu max_total_ticks".to_string(),
                        });
                    }
                    continue;
                }
                break;
            }

            let chosen = match self.config.policy {
                SchedulerPolicy::Fifo | SchedulerPolicy::RoundRobin => {
                    ready_fifo.pop_front().expect("fila pronta não vazia")
                }
                SchedulerPolicy::PriorityWithAging => {
                    let (best_pos, _) = ready_prio
                        .iter()
                        .enumerate()
                        .max_by_key(|&(_, &idx)| {
                            (
                                rt[idx].effective_priority,
                                Reverse(rt[idx].spec.arrival_tick),
                                Reverse(rt[idx].order),
                            )
                        })
                        .expect("conjunto pronto não vazio");
                    ready_prio.remove(best_pos)
                }
            };

            let run_slice = match self.config.policy {
                SchedulerPolicy::Fifo => rt[chosen].remaining,
                SchedulerPolicy::RoundRobin | SchedulerPolicy::PriorityWithAging => {
                    rt[chosen].remaining.min(self.config.quantum_ticks)
                }
            };

            if rt[chosen].start_tick.is_none() {
                rt[chosen].start_tick = Some(current_tick);
            }
            dispatch_order.push(rt[chosen].spec.task_id.clone());

            current_tick = current_tick.checked_add(run_slice).ok_or_else(|| {
                UsfError::ResourceBudgetExceeded {
                    zone: TrustZone::Z2,
                    detail: "overflow no contador de ticks do escalonador".to_string(),
                }
            })?;
            if current_tick > self.config.max_total_ticks {
                return Err(UsfError::ResourceBudgetExceeded {
                    zone: TrustZone::Z2,
                    detail: format!(
                        "simulação excedeu max_total_ticks ({current_tick} > {})",
                        self.config.max_total_ticks
                    ),
                });
            }

            rt[chosen].remaining -= run_slice;
            rt[chosen].wait_since_run = 0;

            // Aging determinístico anti-starvation para tarefas que permaneceram esperando
            if self.config.policy == SchedulerPolicy::PriorityWithAging {
                let threshold = self.config.aging_threshold_ticks;
                for &waiting_idx in &ready_prio {
                    rt[waiting_idx].wait_since_run += run_slice;
                    while rt[waiting_idx].wait_since_run >= threshold {
                        rt[waiting_idx].wait_since_run -= threshold;
                        rt[waiting_idx].aging_promotions += 1;
                        rt[waiting_idx].effective_priority =
                            rt[waiting_idx].effective_priority.saturating_add(1);
                    }
                }
            }

            // Enfileira tarefas que chegaram durante o quantum antes de reenfileirar a preemptada
            enqueue_arrivals(
                current_tick,
                &mut rt,
                &mut ready_fifo,
                &mut ready_prio,
                self.config.policy,
            );

            if rt[chosen].remaining == 0 {
                rt[chosen].finish_tick = Some(current_tick);
                completed += 1;
            } else {
                match self.config.policy {
                    SchedulerPolicy::Fifo | SchedulerPolicy::RoundRobin => {
                        ready_fifo.push_back(chosen);
                    }
                    SchedulerPolicy::PriorityWithAging => {
                        ready_prio.push(chosen);
                    }
                }
            }
        }

        let mut metrics = Vec::with_capacity(rt.len());
        let mut max_wait_ticks = 0u64;
        let mut total_turnaround = 0u64;
        for t in &rt {
            let start = t.start_tick.expect("tarefa concluída possui start_tick");
            let finish = t.finish_tick.expect("tarefa concluída possui finish_tick");
            let response_latency_ticks = start.saturating_sub(t.spec.arrival_tick);
            let turnaround_ticks = finish.saturating_sub(t.spec.arrival_tick);
            let wait_ticks = turnaround_ticks.saturating_sub(t.spec.burst_ticks);
            max_wait_ticks = max_wait_ticks.max(wait_ticks);
            total_turnaround = total_turnaround.saturating_add(turnaround_ticks);
            metrics.push(TaskScheduleMetrics {
                task_id: t.spec.task_id.clone(),
                arrival_tick: t.spec.arrival_tick,
                start_tick: start,
                finish_tick: finish,
                response_latency_ticks,
                turnaround_ticks,
                wait_ticks,
                aging_promotions: t.aging_promotions,
            });
        }

        let avg_turnaround_millis = total_turnaround
            .saturating_mul(1_000)
            .checked_div(metrics.len() as u64)
            .unwrap_or(0);
        let schedule_digest = canonical_struct_digest(&ScheduleDigestPreimage {
            policy: self.config.policy,
            quantum_ticks: self.config.quantum_ticks,
            total_ticks: current_tick,
            dispatch_order: &dispatch_order,
            metrics: &metrics,
        })?;

        Ok(SchedulerReceipt {
            policy: self.config.policy,
            quantum_ticks: self.config.quantum_ticks,
            completed_tasks: completed,
            total_ticks: current_tick,
            max_wait_ticks,
            avg_turnaround_millis,
            starvation_prevented: completed == total_tasks,
            dispatch_order,
            metrics,
            schedule_digest,
        })
    }

    pub fn snapshot_to_store(
        &mut self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(SchedulerReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let receipt = self.run_to_completion()?;
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f8_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab23-scheduler-anti-starvation",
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

#[derive(Debug, Clone, Serialize)]
struct VcpuState {
    ept: BTreeMap<u64, (u64, GuestPagePerms)>,
    ticks_executed: u64,
}

#[derive(Serialize)]
struct HypervisorStatePreimage<'a> {
    vcpus: &'a BTreeMap<u32, VcpuState>,
    vm_exits: &'a [VmExitRecord],
    fhs_policy_digest: &'a str,
}

/// Laboratório `LAB-25`: hypervisor determinístico com isolamento EPT/NPT e FHS estrito.
#[derive(Debug, Clone)]
pub struct Lab25Hypervisor {
    config: HypervisorConfig,
    vcpus: BTreeMap<u32, VcpuState>,
    host_frame_owners: BTreeMap<u64, u32>,
    vm_exits: Vec<VmExitRecord>,
}

impl Lab25Hypervisor {
    pub const LAB_ID: &'static str = "LAB-25";
    pub const COMPONENT_ID: &'static str = "usf.lab25.hypervisor";

    pub fn new(config: HypervisorConfig) -> Result<Self, UsfError> {
        if config.max_vcpus == 0
            || config.max_vcpus > 16
            || config.page_size_bytes < 4_096
            || !config.page_size_bytes.is_power_of_two()
            || config.max_guest_pages_per_vcpu == 0
            || config.max_host_frames == 0
        {
            return Err(UsfError::SchemaValidation {
                detail: "HypervisorConfig inválido: max_vcpus em 1..=16 e page_size_bytes potência de 2 >= 4096".to_string(),
            });
        }
        Ok(Self {
            config,
            vcpus: BTreeMap::new(),
            host_frame_owners: BTreeMap::new(),
            vm_exits: Vec::new(),
        })
    }

    pub fn create_vcpu(&mut self, vcpu_id: u32) -> Result<(), UsfError> {
        if self.vcpus.contains_key(&vcpu_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("vCPU {vcpu_id} já existe"),
            });
        }
        if self.vcpus.len() >= self.config.max_vcpus {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!("limite max_vcpus atingido ({})", self.config.max_vcpus),
            });
        }
        self.vcpus.insert(
            vcpu_id,
            VcpuState {
                ept: BTreeMap::new(),
                ticks_executed: 0,
            },
        );
        Ok(())
    }

    pub fn map_guest_page(
        &mut self,
        vcpu_id: u32,
        guest_pfn: u64,
        host_pfn: u64,
        perms: GuestPagePerms,
    ) -> Result<(), UsfError> {
        if host_pfn >= self.config.max_host_frames as u64 {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "host_pfn {host_pfn} excede max_host_frames ({})",
                    self.config.max_host_frames
                ),
            });
        }
        if let Some(&owner) = self.host_frame_owners.get(&host_pfn) {
            if owner != vcpu_id {
                return Err(UsfError::PolicyDenied {
                    detail: format!(
                        "violação de isolamento EPT/NPT: host_pfn {host_pfn} já pertence à vCPU {owner}"
                    ),
                });
            }
        }
        let vcpu = self
            .vcpus
            .get_mut(&vcpu_id)
            .ok_or_else(|| UsfError::SchemaValidation {
                detail: format!("vCPU {vcpu_id} inexistente"),
            })?;
        if !vcpu.ept.contains_key(&guest_pfn)
            && vcpu.ept.len() >= self.config.max_guest_pages_per_vcpu
        {
            return Err(UsfError::ResourceBudgetExceeded {
                zone: TrustZone::Z2,
                detail: format!(
                    "vCPU {vcpu_id} excedeu max_guest_pages_per_vcpu ({})",
                    self.config.max_guest_pages_per_vcpu
                ),
            });
        }
        vcpu.ept.insert(guest_pfn, (host_pfn, perms));
        self.host_frame_owners.insert(host_pfn, vcpu_id);
        Ok(())
    }

    pub fn translate_guest_addr(
        &mut self,
        vcpu_id: u32,
        guest_addr: u64,
        access: GuestAccessKind,
    ) -> Result<u64, UsfError> {
        let guest_pfn = guest_addr / self.config.page_size_bytes;
        let offset = guest_addr % self.config.page_size_bytes;

        let entry = {
            let vcpu = self
                .vcpus
                .get(&vcpu_id)
                .ok_or_else(|| UsfError::SchemaValidation {
                    detail: format!("vCPU {vcpu_id} inexistente"),
                })?;
            vcpu.ept.get(&guest_pfn).copied()
        };

        let Some((host_pfn, perms)) = entry else {
            self.vm_exits.push(VmExitRecord {
                vcpu_id,
                reason: "EPT_UNMAPPED_PAGE".to_string(),
                fault_addr: Some(guest_addr),
                trapped_opcode: None,
            });
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "VM-exit EPT_UNMAPPED_PAGE na vCPU {vcpu_id} para guest_addr 0x{guest_addr:x}"
                ),
            });
        };

        let permitted = match access {
            GuestAccessKind::Read => perms.read,
            GuestAccessKind::Write => perms.write,
            GuestAccessKind::Execute => perms.execute,
        };
        if !permitted {
            self.vm_exits.push(VmExitRecord {
                vcpu_id,
                reason: format!("EPT_PERMISSION_FAULT:{access:?}"),
                fault_addr: Some(guest_addr),
                trapped_opcode: None,
            });
            return Err(UsfError::PolicyDenied {
                detail: format!(
                    "VM-exit EPT_PERMISSION_FAULT ({access:?}) na vCPU {vcpu_id} em guest_addr 0x{guest_addr:x}"
                ),
            });
        }

        host_pfn
            .checked_mul(self.config.page_size_bytes)
            .and_then(|base| base.checked_add(offset))
            .ok_or_else(|| UsfError::PolicyDenied {
                detail: "overflow na tradução de endereço físico de host".to_string(),
            })
    }

    pub fn step_vcpu(
        &mut self,
        vcpu_id: u32,
        instruction: &GuestInstruction,
    ) -> Result<u64, UsfError> {
        if !self.vcpus.contains_key(&vcpu_id) {
            return Err(UsfError::SchemaValidation {
                detail: format!("vCPU {vcpu_id} inexistente"),
            });
        }
        match instruction {
            GuestInstruction::Compute { ticks } => {
                let vcpu = self.vcpus.get_mut(&vcpu_id).expect("vCPU verificada acima");
                vcpu.ticks_executed = vcpu.ticks_executed.checked_add(*ticks).ok_or_else(|| {
                    UsfError::ResourceBudgetExceeded {
                        zone: TrustZone::Z2,
                        detail: "overflow de ticks na vCPU".to_string(),
                    }
                })?;
                Ok(vcpu.ticks_executed)
            }
            GuestInstruction::GuestMemAccess { guest_addr, access } => {
                self.translate_guest_addr(vcpu_id, *guest_addr, *access)
            }
            GuestInstruction::Privileged { opcode } => {
                self.vm_exits.push(VmExitRecord {
                    vcpu_id,
                    reason: "PRIVILEGED_INSTRUCTION_TRAP".to_string(),
                    fault_addr: None,
                    trapped_opcode: Some(opcode.clone()),
                });
                Err(UsfError::PolicyDenied {
                    detail: format!(
                        "instrução privilegiada '{opcode}' interceptada fail-closed na vCPU {vcpu_id}"
                    ),
                })
            }
        }
    }

    pub fn vm_exits(&self) -> &[VmExitRecord] {
        &self.vm_exits
    }

    pub fn snapshot_to_store(
        &self,
        store: &mut ArtifactStore,
        artifact_id: &str,
        created_at_utc: &str,
    ) -> Result<(HypervisorReceipt, ArtifactContract, EvidenceContract), UsfError> {
        let fhs = Self::fhs_mount_policy();
        fhs.validate(TrustZone::Z2)?;

        // Verifica invariante de isolamento EPT/NPT: nenhum host_pfn compartilhado entre vCPUs
        let mut seen_host_frames: BTreeMap<u64, u32> = BTreeMap::new();
        let mut mapped_pages_total = 0usize;
        for (&vcpu_id, state) in &self.vcpus {
            for &(host_pfn, _) in state.ept.values() {
                if let Some(&prev_owner) = seen_host_frames.get(&host_pfn) {
                    if prev_owner != vcpu_id {
                        return Err(UsfError::ArtifactIntegrity {
                            artifact_id: artifact_id.to_string(),
                            detail: format!(
                                "isolamento EPT violado: host_pfn {host_pfn} compartilhado entre vCPU {prev_owner} e vCPU {vcpu_id}"
                            ),
                        });
                    }
                }
                seen_host_frames.insert(host_pfn, vcpu_id);
                mapped_pages_total += 1;
            }
        }

        let fhs_policy_digest = canonical_struct_digest(&fhs)?;
        let state_digest = canonical_struct_digest(&HypervisorStatePreimage {
            vcpus: &self.vcpus,
            vm_exits: &self.vm_exits,
            fhs_policy_digest: &fhs_policy_digest,
        })?;
        let receipt = HypervisorReceipt {
            vcpu_count: self.vcpus.len(),
            mapped_pages_total,
            trapped_vmexits: self.vm_exits.len(),
            ept_isolation_verified: true,
            fhs_policy_digest,
            state_digest,
        };
        let payload = canonicalize_struct(&receipt)?;
        let ac = store.store_payload(
            artifact_id,
            payload.as_bytes(),
            CanonicalizationMode::Utf8NfcRfc8785Jcs,
            "application/json",
            Self::COMPONENT_ID,
            Vec::new(),
            created_at_utc,
        )?;
        let evc = build_f8_evidence(
            format!("evc-{artifact_id}"),
            Self::LAB_ID,
            "chk-lab25-hypervisor-ept-fhs",
            ac.content_digest.clone(),
            created_at_utc,
        )?;
        Ok((receipt, ac, evc))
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
