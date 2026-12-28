//! Submódulo criptográfico e de integridade do Bloco `F8`:
//! `LAB-09` (`Lab09Blockchain`) e `LAB-10` (`Lab10EducationalCipher` + guarda `USF-I10`).
//!
//! Os tipos e funções públicos deste submódulo são reexportados integralmente por
//! `crate::labs_f8`.

use serde::{Deserialize, Serialize};

use crate::canonical::{
    canonical_struct_digest, canonicalize_struct, sha256_bytes_hex, sha256_digest,
};
use crate::contracts::{
    ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract, ExecutionScope,
    FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection, RuntimeCycleSpec,
    TransportBinding, TrustZone, UniversalComponentContract, UsfError, SCHEMA_LAB_MANIFEST_V1,
    SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs_f8::{
    blockchain_receipt_schema_ref, build_f8_evidence, educational_cipher_receipt_schema_ref,
    LAB10_EDUCATIONAL_ALGORITHM_ID, PORT_TYPE_BLOCKCHAIN_RECEIPT_V1,
    PORT_TYPE_EDUCATIONAL_CIPHER_RECEIPT_V1,
};
use crate::store::ArtifactStore;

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
