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

use arkhe_os_core::types::ArkheHash;
use mmr::MerkleMountainRange;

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
        }
    }

    /// Calcula o resumo criptográfico determinístico de um registro de proveniência.
    fn compute_record_hash(
        id: u64,
        ts: u64,
        subject: Digest32,
        payload_digest: Digest32,
        causal_parents: &[Digest32],
    ) -> Digest32 {
        let mut buf = Vec::with_capacity(16 + 32 + 32 + causal_parents.len() * 32);
        buf.extend_from_slice(&id.to_be_bytes());
        buf.extend_from_slice(&ts.to_be_bytes());
        buf.extend_from_slice(&subject.0);
        buf.extend_from_slice(&payload_digest.0);
        for parent in causal_parents {
            buf.extend_from_slice(&parent.0);
        }
        Digest32::blake3(b"arkhe-os:wormgraph:record:v1\0", &buf)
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
        let record_hash =
            Self::compute_record_hash(id, ts, subject, payload_digest, &causal_parents);

        let envelope = EvidenceEnvelope {
            record_hash,
            kind: format!("arkhe-os:record:{id}:{ts}"),
            subject,
            payload_digest,
            policy_digest: None,
            causal_parents,
        };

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

    /// Persiste um checkpoint atômico verificado do `WormGraph` e do maior segmento WAL selado.
    pub async fn save_checkpoint(
        &self,
        wal: &mut wal::WriteAheadLog,
    ) -> Result<Option<usize>, String> {
        self.verify_chain()?;
        self.verify_canonical().await?;

        let Some(compacted_segment_index) = wal
            .seal_active_segment()
            .map_err(|e| format!("falha ao selar segmento ativo para checkpoint: {e}"))?
        else {
            return Ok(None);
        };

        let checkpoint = wal::WormGraphCheckpoint {
            compacted_segment_index,
            chain: self.chain.clone(),
        };
        let bytes = checkpoint
            .to_bytes()
            .map_err(|e| format!("falha ao serializar checkpoint do WormGraph: {e}"))?;
        wal.write_checkpoint_atomic(&bytes)
            .map_err(|e| format!("falha ao persistir checkpoint atômico: {e}"))?;

        Ok(Some(compacted_segment_index))
    }

    /// Persiste o checkpoint atômico e compacta os segmentos WAL selados cobertos por ele.
    pub async fn checkpoint_and_compact(
        &self,
        wal: &mut wal::WriteAheadLog,
    ) -> Result<Option<(usize, Vec<usize>)>, String> {
        let Some(compacted_segment_index) = self.save_checkpoint(wal).await? else {
            return Ok(None);
        };
        let removed = wal
            .compact_through(compacted_segment_index)
            .map_err(|e| format!("falha ao compactar segmentos WAL selados: {e}"))?;
        Ok(Some((compacted_segment_index, removed)))
    }

    /// Restaura o `WormGraph` a partir de `checkpoint.bin` no diretório informado, quando presente.
    pub async fn load_checkpoint(dir: &std::path::Path) -> Result<Option<(Self, usize)>, String> {
        let checkpoint_path = dir.join(wal::CHECKPOINT_FILENAME);
        if !checkpoint_path.exists() {
            return Ok(None);
        }

        let bytes = std::fs::read(&checkpoint_path).map_err(|e| {
            format!(
                "falha ao ler checkpoint em '{}': {e}",
                checkpoint_path.display()
            )
        })?;
        let checkpoint = wal::WormGraphCheckpoint::from_bytes(&bytes).map_err(|e| {
            format!(
                "checkpoint inválido em '{}': {e}",
                checkpoint_path.display()
            )
        })?;

        let mut graph = Self::new();
        for (idx, envelope) in checkpoint.chain.into_iter().enumerate() {
            let expected_hash = envelope.record_hash;
            let committed = graph
                .canonical
                .append_verified(envelope.clone())
                .await
                .map_err(|e| {
                    format!("falha ao restaurar envelope {idx} do checkpoint no canônico: {e}")
                })?;
            if committed != expected_hash {
                return Err(format!(
                    "divergência no hash confirmado ao restaurar envelope {idx} do checkpoint"
                ));
            }
            graph.chain.push(envelope);
        }

        graph.verify_chain()?;
        graph.verify_canonical().await?;
        Ok(Some((graph, checkpoint.compacted_segment_index)))
    }
}

#[cfg(test)]
mod tests {
    use super::cid::*;
    use super::mmr::*;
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
