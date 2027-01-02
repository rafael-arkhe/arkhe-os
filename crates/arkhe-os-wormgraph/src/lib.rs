pub mod cid;
pub mod cll;
pub mod index;
pub mod mmr;
pub mod record;
pub mod wal;

pub use arkhe_core::{
    evidence::{EvidenceCommitter, EvidenceEnvelope, EvidenceReader},
    Digest32,
};
pub use arkhe_wormgraph::WormGraph as CanonicalWormGraph;
pub use record::{
    validate_effect_transition, DurableIntentConfirmation, EffectChainSummary, EffectIntentRecord,
    EffectLedgerError, EffectLedgerPort, EffectRecord, EffectState, EffectTransitionContext,
    EffectTransitionError, EffectTransitionRecord, IdempotencyMode, IdempotencyRecordSnapshot,
    OutcomeReport, P2FailClosedErrorCode, P2FailClosedErrorEnvelope, PqcSignedOutcomeReport,
    SignedOutcomeReport, AOS_EFFECT_CONTRACT_ID, AOS_EFFECT_CONTRACT_VERSION,
    AOS_EFFECT_PQC_FIPS204_CONTEXT, P2_CODE_BYPASS_ATTEMPT_DENIED,
    P2_CODE_ECON_ISOLATION_VIOLATION, P2_CODE_LEDGER_PERSISTENCE_FAILURE, P2_CODE_REVOKED_AT_USE,
    P2_CODE_TARGET_AUTH_REJECTED,
};
pub use wal::{dispatch_after_durable_intent, WormgraphEffectLedger};

use std::sync::atomic::{AtomicUsize, Ordering};

use arkhe_os_core::types::ArkheHash;
use cid::compute_cid_v1;
use index::sqlite::EventIndexRecord;
use mmr::MerkleMountainRange;
use wal::{WalConfig, WriteAheadLog};

/// Tamanho máximo de lote por transação SQLite durante a reidratação do WAL.
pub const RECOVERY_INDEX_BATCH_SIZE: usize = 2048;

/// Estado MMR respaldado por hashing real BLAKE3 via `MerkleMountainRange`.
pub struct MmrState {
    pub size: u64,
    mmr: MerkleMountainRange,
}

impl std::fmt::Debug for MmrState {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("MmrState")
            .field("size", &self.size)
            .field("root", &hex::encode(self.bagged_root()))
            .finish()
    }
}

impl Default for MmrState {
    fn default() -> Self {
        Self::empty()
    }
}

impl MmrState {
    pub fn empty() -> Self {
        Self {
            size: 0,
            mmr: MerkleMountainRange::new(),
        }
    }

    pub fn append(&mut self, leaf: [u8; 32]) -> Result<(), String> {
        self.mmr.append(ArkheHash(leaf));
        self.size = self
            .size
            .checked_add(1)
            .ok_or_else(|| "estouro de tamanho do estado MMR".to_string())?;
        Ok(())
    }

    pub fn bagged_root(&self) -> [u8; 32] {
        self.mmr.root_hash().0
    }
}

/// Adaptador de proveniência do `arkhe-os` integrado ao `arkhe-wormgraph` canônico
/// publicado em `rafael-arkhe/arkhe-chain`.
#[derive(Default)]
pub struct WormGraph {
    canonical: CanonicalWormGraph,
    chain: Vec<EvidenceEnvelope>,
    verify_chain_calls: AtomicUsize,
}

impl std::fmt::Debug for WormGraph {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("WormGraph")
            .field("len", &self.chain.len())
            .finish()
    }
}

impl WormGraph {
    pub fn new() -> Self {
        Self {
            canonical: CanonicalWormGraph::new(),
            chain: Vec::new(),
            verify_chain_calls: AtomicUsize::new(0),
        }
    }

    /// Registra um novo envelope de evidência no `arkhe-wormgraph` canônico,
    /// encadeando o `record_hash` anterior como pai causal.
    pub async fn append(&mut self, id: u64, data: Vec<u8>, ts: u64) -> Result<Digest32, String> {
        let subject = Digest32::blake3(b"arkhe-os:wormgraph:subject:v1\0", &id.to_be_bytes());
        let payload_digest = Digest32::blake3(b"arkhe-os:wormgraph:payload:v1\0", &data);
        let causal_parents = self
            .chain
            .last()
            .map(|prev| vec![prev.record_hash])
            .unwrap_or_default();

        let mut envelope = EvidenceEnvelope {
            record_hash: Digest32::ZERO,
            kind: format!("arkhe-os:record:{id}:{ts}"),
            subject,
            payload_digest,
            policy_digest: None,
            causal_parents,
        };
        let record_hash = CanonicalWormGraph::compute_record_hash(&envelope);
        envelope.record_hash = record_hash;

        let committed = self.canonical.append_verified(envelope.clone()).await?;
        if committed != record_hash {
            return Err("divergência no hash confirmado pelo arkhe-wormgraph canônico".to_string());
        }
        self.chain.push(envelope);
        Ok(committed)
    }

    /// Consulta um envelope de evidência diretamente no `arkhe-wormgraph` canônico.
    pub async fn get(&self, record_hash: Digest32) -> Result<Option<EvidenceEnvelope>, String> {
        self.canonical.get(record_hash).await
    }

    /// Verifica a integridade causal e ausência de colisões na cadeia local.
    pub fn verify_chain(&self) -> Result<(), String> {
        self.verify_chain_calls.fetch_add(1, Ordering::Relaxed);
        let mut expected_parent: Option<Digest32> = None;
        for (idx, envelope) in self.chain.iter().enumerate() {
            match expected_parent {
                None => {
                    if !envelope.causal_parents.is_empty() {
                        return Err(format!(
                            "registro gênese na posição {idx} não deve declarar pais causais"
                        ));
                    }
                }
                Some(parent) => {
                    if envelope.causal_parents != vec![parent] {
                        return Err(format!("quebra de encadeamento causal na posição {idx}"));
                    }
                }
            }
            if envelope.record_hash.0 == [0u8; 32] {
                return Err(format!("record_hash nulo proibido na posição {idx}"));
            }
            expected_parent = Some(envelope.record_hash);
        }
        Ok(())
    }

    /// Verifica tanto o encadeamento causal quanto a correspondência exata
    /// de cada envelope no armazenamento canônico `arkhe-wormgraph`.
    pub async fn verify_canonical(&self) -> Result<(), String> {
        self.verify_chain()?;
        for (idx, envelope) in self.chain.iter().enumerate() {
            let stored = self
                .canonical
                .get(envelope.record_hash)
                .await?
                .ok_or_else(|| {
                    format!("envelope ausente no arkhe-wormgraph canônico na posição {idx}")
                })?;
            if stored != *envelope {
                return Err(format!(
                    "envelope divergente no arkhe-wormgraph canônico na posição {idx}"
                ));
            }
        }
        Ok(())
    }

    pub fn len(&self) -> usize {
        self.chain.len()
    }

    pub fn is_empty(&self) -> bool {
        self.chain.is_empty()
    }

    /// Retorna a cadeia local de envelopes de evidência.
    pub fn chain(&self) -> &[EvidenceEnvelope] {
        &self.chain
    }

    /// Retorna quantas vezes `verify_chain` foi executado nesta instância.
    pub fn verify_chain_call_count(&self) -> usize {
        self.verify_chain_calls.load(Ordering::Relaxed)
    }
}

/// Abre o WAL, reidrata o `WormGraph` em fluxo por lotes, sincroniza o `SqliteIndex` em lotes
/// transacionais via `tokio::task::spawn_blocking` e valida a cadeia canônica em uma única passagem.
pub async fn recover_from_wal(wal_config: WalConfig) -> Result<(WriteAheadLog, WormGraph), String> {
    let data_dir = wal_config.dir.clone();
    let mut wal = tokio::task::spawn_blocking(move || WriteAheadLog::open(wal_config))
        .await
        .map_err(|e| format!("falha na tarefa bloqueante de abertura do WAL: {e}"))?
        .map_err(|e| format!("falha ao abrir WAL em '{}': {e}", data_dir.display()))?;

    let mut graph = WormGraph::new();
    let mut after_seq: i64 = 0;
    let mut next_idx: u64 = 0;

    loop {
        let (returned_wal, chunk_res) = tokio::task::spawn_blocking(move || {
            let res = wal.recover_chunk(after_seq, RECOVERY_INDEX_BATCH_SIZE);
            (wal, res)
        })
        .await
        .map_err(|e| format!("falha na tarefa bloqueante de recuperação do WAL: {e}"))?;
        wal = returned_wal;

        let (last_seq, payloads) = chunk_res.map_err(|e| {
            format!(
                "falha ao recuperar entradas WAL em '{}': {e}",
                data_dir.display()
            )
        })?;
        if payloads.is_empty() {
            break;
        }
        after_seq = last_seq;

        let mut chunk_records = Vec::with_capacity(payloads.len());
        for payload in payloads {
            let idx = next_idx;
            next_idx += 1;
            let cid = compute_cid_v1(&payload);
            let payload_hash = blake3::hash(&payload).as_bytes().to_vec();
            let record_hash = graph
                .append(idx, payload, 0)
                .await
                .map_err(|e| format!("falha ao reidratar registro {idx} no WormGraph: {e}"))?;

            chunk_records.push(EventIndexRecord {
                sequence: idx as i64,
                kind: 0,
                timestamp_ns: 0,
                cid,
                record_hash: record_hash.0.to_vec(),
                payload_hash,
            });
        }

        let mut index = wal.index();
        tokio::task::spawn_blocking(move || -> Result<(), String> {
            index
                .replay_chunked(chunk_records.into_iter(), RECOVERY_INDEX_BATCH_SIZE)
                .map_err(|e| format!("falha ao indexar lote de registros no SqliteIndex: {e}"))?;
            Ok(())
        })
        .await
        .map_err(|e| format!("falha na tarefa bloqueante de indexação do SqliteIndex: {e}"))??;
    }

    graph
        .verify_canonical()
        .await
        .map_err(|e| format!("falha na verificação canônica do WormGraph: {e}"))?;

    Ok((wal, graph))
}

#[cfg(test)]
mod tests {
    use super::cid::*;
    use super::record::*;
    use super::*;
    use arkhe_os_core::types::ArkheHash;

    #[test]
    fn test_wormgraph() {
        let cid = compute_cid_v1(b"test data");
        assert!(cid.starts_with("bafk"));

        let mut mmr = MerkleMountainRange::new();
        mmr.append(ArkheHash::from_bytes(b"data1"));
        mmr.append(ArkheHash::from_bytes(b"data2"));
        let root = mmr.root_hash();
        assert_ne!(root, ArkheHash::from_bytes(&[]));

        let rec = Record {
            id: 1,
            payload: vec![1, 2, 3],
            record_hash: ArkheHash::from_bytes(b"rec"),
        };
        assert_eq!(rec.id, 1);
    }

    #[test]
    fn test_mmr_state_real_hash_not_stub() {
        let mut state = MmrState::empty();
        let empty_root = state.bagged_root();
        assert_ne!(empty_root, [0x42; 32]);

        state.append(ArkheHash::from_bytes(b"folha-1").0).unwrap();
        let root_1 = state.bagged_root();
        assert_eq!(state.size, 1);
        assert_ne!(root_1, [0x42; 32]);
        assert_ne!(root_1, empty_root);

        state.append(ArkheHash::from_bytes(b"folha-2").0).unwrap();
        let root_2 = state.bagged_root();
        assert_eq!(state.size, 2);
        assert_ne!(root_2, root_1);
        assert_ne!(root_2, [0x42; 32]);
    }

    #[tokio::test]
    async fn test_canonical_wormgraph_provenance_and_tamper_detection() {
        let mut wg = WormGraph::new();
        assert!(wg.is_empty());

        let h1 = wg
            .append(1, b"evidencia-1".to_vec(), 1_700_000_001)
            .await
            .unwrap();
        let h2 = wg
            .append(2, b"evidencia-2".to_vec(), 1_700_000_002)
            .await
            .unwrap();
        assert_eq!(wg.len(), 2);
        assert_ne!(h1, h2);

        wg.verify_chain().unwrap();
        wg.verify_canonical().await.unwrap();

        let stored = wg
            .get(h2)
            .await
            .unwrap()
            .expect("envelope gravado no canônico");
        assert_eq!(stored.causal_parents, vec![h1]);

        // Falsificação do encadeamento causal deve falhar fechado.
        wg.chain[1].causal_parents = vec![Digest32([0x99; 32])];
        assert!(wg.verify_chain().is_err());
        assert!(wg.verify_canonical().await.is_err());
    }
}
