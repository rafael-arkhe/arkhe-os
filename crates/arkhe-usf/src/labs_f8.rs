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

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct, sha256_digest};
use crate::contracts::{
    ArtifactContract, CanonicalizationMode, EpistemicClaim, EvidenceContract, EvidenceScope,
    EvidenceVerdict, FhsMountPolicy, LabManifest, Plane, PortContract, PortDirection,
    RuntimeCycleSpec, TransportBinding, TrustZone, UniversalComponentContract, UsfError,
    SCHEMA_EVC_V1, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::store::ArtifactStore;

pub use crate::labs_f8_crypto::*;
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
