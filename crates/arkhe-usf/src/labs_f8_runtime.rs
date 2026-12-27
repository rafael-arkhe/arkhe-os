//! Submódulo de escalonamento e virtualização do Bloco `F8`:
//! `LAB-23` (`Lab23Scheduler`) e `LAB-25` (`Lab25Hypervisor`).
//!
//! Os tipos e funções públicos deste submódulo são reexportados integralmente por
//! `crate::labs_f8`.

use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet, VecDeque};

use serde::{Deserialize, Serialize};

use crate::canonical::{canonical_struct_digest, canonicalize_struct};
use crate::contracts::{
    ArtifactContract, BootMountMode, CanonicalizationMode, DevMountMode, EpistemicClaim,
    EtcMountMode, EvidenceContract, FhsMountPolicy, HomeMountMode, LabManifest, OptMountMode,
    Plane, PortContract, PortDirection, RootMountMode, RuntimeCycleSpec, TmpMountMode,
    TransportBinding, TrustZone, UniversalComponentContract, UsfError, VarMountMode,
    FHS_DEV_MINIMAL_ALLOWLIST, SCHEMA_LAB_MANIFEST_V1, SCHEMA_PC_V1, SCHEMA_UCC_V1,
};
use crate::labs_f8::{
    build_f8_evidence, hypervisor_receipt_schema_ref, scheduler_receipt_schema_ref,
    PORT_TYPE_HYPERVISOR_RECEIPT_V1, PORT_TYPE_SCHEDULER_RECEIPT_V1,
};
use crate::store::ArtifactStore;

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
