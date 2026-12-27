//! Suíte de Testes Positivos, Adversariais (*fail-closed*) e Integração E2E
//! para o Bloco F8 (`15 -> 20/25` laboratórios): `LAB-09` (Blockchain),
//! `LAB-10` (Encryption Algorithm + `USF-I10`), `LAB-11` (CPU Emulator),
//! `LAB-23` (Scheduler) e `LAB-25` (Hypervisor).

use std::collections::{BTreeMap, BTreeSet};

use arkhe_usf::canonical::{canonical_struct_digest, parse_closed_json, sha256_digest};
use arkhe_usf::contracts::{
    BootMountMode, CanonicalizationMode, DevMountMode, EventEnvelope, EvidenceVerdict,
    ExecutionContract, ExecutionScope, FhsAccessOp, FhsAccessRequest, FhsMountPolicy,
    LifecycleRecord, LifecycleState, NetworkEgress, ResourceBudget, RootMountMode, TrustZone,
    UniversalComponentContract, UsfError, SCHEMA_EVENT_V1,
};
use arkhe_usf::governance::{
    invoke_component_guarded, ExecutionBroker, PolicyEngine, PolicyRequest, PolicyRule,
    PolicyVerdict,
};
use arkhe_usf::labs_f8::{
    BlockchainConfig, BlockchainReceipt, BlockchainTx, CpuEmulatorConfig, CpuEmulatorReceipt,
    CpuInstruction, EducationalCipherConfig, EducationalCipherEnvelope, EducationalCipherReceipt,
    GuestAccessKind, GuestInstruction, GuestPagePerms, HypervisorConfig, HypervisorReceipt,
    Lab09Blockchain, Lab10EducationalCipher, Lab11CpuEmulator, Lab23Scheduler, Lab25Hypervisor,
    ScheduledTaskSpec, SchedulerConfig, SchedulerPolicy, SchedulerReceipt,
    LAB10_EDUCATIONAL_ALGORITHM_ID,
};
use arkhe_usf::orchestrator::BuildOrchestrator;
use arkhe_usf::store::ArtifactStore;

fn default_budget() -> ResourceBudget {
    ResourceBudget {
        cpu_millicores: 250,
        memory_mib: 64,
        disk_mib: 16,
        network_egress: NetworkEgress::Deny,
    }
}

fn sample_event(idempotency_key: &str, payload_digest: &str, seq: u64) -> EventEnvelope {
    EventEnvelope {
        schema_version: SCHEMA_EVENT_V1.to_string(),
        event_id: format!("evt-f8-{seq:04}"),
        idempotency_key: idempotency_key.to_string(),
        sequence_no: seq,
        causation_id: "cause-f8-labs".to_string(),
        producer_identity: "usf.f8.runner".to_string(),
        occurred_at_utc: "2026-12-27T15:00:00Z".to_string(),
        payload_digest: payload_digest.to_string(),
    }
}

fn issue_f8_ec(
    broker: &mut ExecutionBroker,
    policy: &mut PolicyEngine,
    ucc: &UniversalComponentContract,
    fhs_policy: FhsMountPolicy,
    idem_key: &str,
) -> (ExecutionContract, LifecycleRecord) {
    policy.add_rule(PolicyRule {
        identity: "usf-f8-runner".to_string(),
        lab_id: ucc.lab_id.clone(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Lab,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f8-runner".to_string(),
            lab_id: ucc.lab_id.clone(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let ec = broker
        .issue_execution_contract_with_fhs_policy(
            ucc,
            &lc,
            policy,
            &decision,
            TrustZone::Z2,
            idem_key,
            default_budget(),
            fhs_policy,
            5_000,
        )
        .unwrap();
    (ec, lc)
}

// ============================================================================
// 1. LAB-09 (Blockchain): SHA-256 + Merkle + detecção fail-closed de adulteração
// ============================================================================
#[test]
fn lab09_blockchain_merkle_and_tamper_fail_closed() {
    let cfg = BlockchainConfig {
        max_block_txs: 4,
        max_block_bytes: 4_096,
        max_tx_payload_bytes: 128,
        max_chain_height: 16,
    };
    let mut chain = Lab09Blockchain::new(cfg, "2026-12-27T15:00:00Z").unwrap();

    // Positivo 1: encadeamento determinístico com número ímpar de transações (Merkle)
    let txs_b1 = vec![
        BlockchainTx {
            tx_id: "tx-001".to_string(),
            sender: "alice".to_string(),
            recipient: "bob".to_string(),
            amount: 50,
            nonce: 1,
            payload: "transferencia-1".to_string(),
        },
        BlockchainTx {
            tx_id: "tx-002".to_string(),
            sender: "bob".to_string(),
            recipient: "carol".to_string(),
            amount: 20,
            nonce: 1,
            payload: "transferencia-2".to_string(),
        },
        BlockchainTx {
            tx_id: "tx-003".to_string(),
            sender: "carol".to_string(),
            recipient: "dave".to_string(),
            amount: 10,
            nonce: 1,
            payload: "transferencia-3".to_string(),
        },
    ];
    let expected_merkle = Lab09Blockchain::compute_merkle_root(&txs_b1).unwrap();
    let b1 = chain.append_block(txs_b1, "2026-12-27T15:00:01Z").unwrap();
    assert_eq!(b1.height, 1);
    assert_eq!(b1.merkle_root, expected_merkle);
    assert_eq!(b1.prev_hash, chain.blocks()[0].block_hash);

    let b2 = chain
        .append_block(
            vec![BlockchainTx {
                tx_id: "tx-004".to_string(),
                sender: "dave".to_string(),
                recipient: "alice".to_string(),
                amount: 5,
                nonce: 2,
                payload: "retorno".to_string(),
            }],
            "2026-12-27T15:00:02Z",
        )
        .unwrap();
    assert_eq!(b2.height, 2);
    assert_eq!(b2.prev_hash, b1.block_hash);
    Lab09Blockchain::verify_chain(chain.blocks(), cfg).unwrap();

    // Persistência no ArtifactStore + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = chain
        .snapshot_to_store(&mut store, "art-lab09-chain", "2026-12-27T15:00:03Z")
        .unwrap();
    assert!(receipt.integrity_verified);
    assert_eq!(receipt.chain_height, 2);
    assert_eq!(receipt.total_transactions, 4);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    assert_eq!(evc.subject_artifact_digest, ac.content_digest);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: BlockchainReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 1: adulteração de 1 campo de transação invalida Merkle root fail-closed
    let mut tampered_tx = chain.blocks().to_vec();
    tampered_tx[1].transactions[0].amount = 9_999;
    assert!(matches!(
        Lab09Blockchain::verify_chain(&tampered_tx, cfg),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 2: previous_hash divergente no bloco 2 -> ERR_ARTIFACT_INTEGRITY
    let mut tampered_prev = chain.blocks().to_vec();
    tampered_prev[2].prev_hash = sha256_digest(b"forged-prev-hash");
    assert!(matches!(
        Lab09Blockchain::verify_chain(&tampered_prev, cfg),
        Err(UsfError::ArtifactIntegrity { .. })
    ));

    // Adversarial 3: excesso de transações / tamanho de bloco -> fail-closed
    let too_many_txs: Vec<BlockchainTx> = (0..5)
        .map(|i| BlockchainTx {
            tx_id: format!("tx-over-{i}"),
            sender: "alice".to_string(),
            recipient: "bob".to_string(),
            amount: 1,
            nonce: i,
            payload: "ok".to_string(),
        })
        .collect();
    assert!(matches!(
        chain.append_block(too_many_txs, "2026-12-27T15:00:04Z"),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    let tight_bytes_cfg = BlockchainConfig {
        max_block_txs: 4,
        max_block_bytes: 120,
        max_tx_payload_bytes: 128,
        max_chain_height: 16,
    };
    let mut tight_chain = Lab09Blockchain::new(tight_bytes_cfg, "2026-12-27T15:00:00Z").unwrap();
    assert!(matches!(
        tight_chain.append_block(
            vec![BlockchainTx {
                tx_id: "tx-big".to_string(),
                sender: "alice".to_string(),
                recipient: "bob".to_string(),
                amount: 1,
                nonce: 1,
                payload: "x".repeat(120),
            }],
            "2026-12-27T15:00:01Z",
        ),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
}

// ============================================================================
// 2. LAB-10 (Encryption Algorithm + USF-I10): bloqueio em PRODUCTION + Lab OK
// ============================================================================
#[test]
fn lab10_educational_cipher_blocked_in_production_by_usf_i10() {
    let mut store = ArtifactStore::new();
    let bin = store
        .store_payload(
            "bin-lab10-test",
            b"usf-lab10-edu-cipher-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab10EducationalCipher::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:01:00Z",
        )
        .unwrap();
    let ucc = Lab10EducationalCipher::ucc(bin.content_digest);
    let manifest = Lab10EducationalCipher::manifest(canonical_struct_digest(&ucc).unwrap());

    // 1. Manifesto exige production_crypto_allowed == false (USF-I10)
    assert!(!manifest.production_crypto_allowed);
    manifest.validate().unwrap();
    let mut forged_manifest = manifest.clone();
    forged_manifest.production_crypto_allowed = true;
    assert!(matches!(
        forged_manifest.validate(),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));

    // 2. PolicyEngine bloqueia LAB-10 em ExecutionScope::Production mesmo com regra explícita
    let mut policy = PolicyEngine::new();
    policy.add_rule(PolicyRule {
        identity: "usf-f8-runner".to_string(),
        lab_id: Lab10EducationalCipher::LAB_ID.to_string(),
        trust_zone: TrustZone::Z2,
        max_scope: ExecutionScope::Production,
        allowed_permissions: ucc.requested_permissions.iter().cloned().collect(),
        allowed_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
    });
    let prod_decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f8-runner".to_string(),
            lab_id: Lab10EducationalCipher::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Production,
        })
        .unwrap();
    assert_eq!(prod_decision.verdict, PolicyVerdict::Deny);
    assert!(matches!(
        policy.verify_decision(&prod_decision),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));

    // 3. ExecutionBroker bloqueia emissão de EC para LAB-10 em Production (USF-I10)
    let mut broker = ExecutionBroker::new("broker-f8-lab10", "usf-f8-broker-secret");
    let mut lc = LifecycleRecord::new(&ucc.component_id, &ucc.artifact_ref);
    lc.transition(LifecycleState::Specified, None).unwrap();
    lc.transition(LifecycleState::Implemented, None).unwrap();
    let broker_err = broker.issue_execution_contract_with_fhs_policy(
        &ucc,
        &lc,
        &policy,
        &prod_decision,
        TrustZone::Z2,
        "idem-lab10-prod-blocked",
        default_budget(),
        Lab10EducationalCipher::fhs_mount_policy(),
        5_000,
    );
    assert!(matches!(
        broker_err,
        Err(UsfError::Lab10ProductionDenied { .. })
    ));

    // 4. API direta do Lab10EducationalCipher bloqueia ExecutionScope::Production
    let cipher = Lab10EducationalCipher::new(EducationalCipherConfig::default()).unwrap();
    let key = b"chave-educacional-lab10-32bytes!";
    let nonce = b"nonce-12byte";
    let plaintext = b"mensagem educacional deterministica USF-I10";
    assert!(matches!(
        cipher.encrypt(ExecutionScope::Production, key, nonce, plaintext),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));

    // 5. Execução controlada em ExecutionScope::Lab via ExecutionBroker passa e verifica roundtrip
    let lab_decision = policy
        .evaluate(&PolicyRequest {
            identity: "usf-f8-runner".to_string(),
            lab_id: Lab10EducationalCipher::LAB_ID.to_string(),
            trust_zone: TrustZone::Z2,
            requested_permissions: ucc.requested_permissions.clone(),
            target_ports: ucc.ports.iter().map(|p| p.port_id.clone()).collect(),
            scope: ExecutionScope::Lab,
        })
        .unwrap();
    assert_eq!(lab_decision.verdict, PolicyVerdict::Allow);
    let ec_lab = broker
        .issue_execution_contract_with_fhs_policy(
            &ucc,
            &lc,
            &policy,
            &lab_decision,
            TrustZone::Z2,
            "idem-lab10-lab-ok",
            default_budget(),
            Lab10EducationalCipher::fhs_mount_policy(),
            5_000,
        )
        .unwrap();
    let outcome = invoke_component_guarded(
        &mut broker,
        Some(&ec_lab),
        &lc,
        &sample_event("idem-lab10-lab-ok", &sha256_digest(plaintext), 1),
        || {
            let (rec, ac, evc) = cipher.execute_to_store(
                ExecutionScope::Lab,
                key,
                nonce,
                plaintext,
                &mut store,
                "art-lab10-edu",
                "2026-12-27T15:01:05Z",
            )?;
            assert_eq!(rec.algorithm_id, LAB10_EDUCATIONAL_ALGORITHM_ID);
            assert!(rec.educational_only);
            assert!(!rec.production_crypto_allowed);
            assert!(rec.roundtrip_verified);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    let stored = store
        .get(&String::from_utf8(outcome.output_bytes).unwrap())
        .unwrap();
    let parsed: EducationalCipherReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert!(!parsed.production_crypto_allowed);

    // 6. Adversarial: adulteração de ciphertext ou downgrade educational_only -> fail-closed
    let env = cipher
        .encrypt(ExecutionScope::Lab, key, nonce, plaintext)
        .unwrap();
    assert_eq!(
        cipher.decrypt(ExecutionScope::Lab, key, &env).unwrap(),
        plaintext
    );
    assert!(matches!(
        cipher.decrypt(ExecutionScope::Production, key, &env),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));
    let mut tampered = env.clone();
    tampered.ciphertext_hex.replace_range(0..2, "ff");
    if tampered.ciphertext_hex == env.ciphertext_hex {
        tampered.ciphertext_hex.replace_range(0..2, "00");
    }
    assert!(matches!(
        cipher.decrypt(ExecutionScope::Lab, key, &tampered),
        Err(UsfError::ArtifactIntegrity { .. })
    ));
    let mut forged_env: EducationalCipherEnvelope = env;
    forged_env.educational_only = false;
    assert!(matches!(
        cipher.decrypt(ExecutionScope::Lab, key, &forged_env),
        Err(UsfError::Lab10ProductionDenied { .. })
    ));
}

// ============================================================================
// 3. LAB-11 (CPU Emulator): orçamento de ciclos, memória de guest e opcode inválido
// ============================================================================
#[test]
fn lab11_cpu_emulator_cycle_budget_and_memory_bounds_fail_closed() {
    let cfg = CpuEmulatorConfig {
        memory_size: 256,
        max_cycles: 32,
        max_program_len: 64,
    };
    let mut cpu = Lab11CpuEmulator::new(cfg).unwrap();

    // Positivo 1: soma 15 + 27 = 42, grava na memória de guest [64] e lê de volta em R3
    let program = vec![
        CpuInstruction::LoadImm { rd: 0, imm: 15 },
        CpuInstruction::LoadImm { rd: 1, imm: 27 },
        CpuInstruction::Add { rd: 0, rs: 1 },
        CpuInstruction::LoadImm { rd: 2, imm: 64 },
        CpuInstruction::StoreMem { rs: 0, addr_reg: 2 },
        CpuInstruction::LoadMem { rd: 3, addr_reg: 2 },
        CpuInstruction::Halt,
    ];
    let cycles = cpu.load_and_run(&program).unwrap();
    assert_eq!(cycles, 7);
    assert_eq!(cpu.registers()[0], 42);
    assert_eq!(cpu.registers()[3], 42);
    assert_eq!(cpu.read_guest_u64(64).unwrap(), 42);

    // Persistência no ArtifactStore + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = cpu
        .snapshot_to_store(&mut store, "art-lab11-cpu", "2026-12-27T15:02:00Z")
        .unwrap();
    assert!(receipt.halted);
    assert_eq!(receipt.cycles_executed, 7);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: CpuEmulatorReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Adversarial 1: loop infinito excede max_cycles -> ResourceBudgetExceeded fail-closed
    let mut cpu_loop = Lab11CpuEmulator::new(cfg).unwrap();
    let infinite = vec![CpuInstruction::Nop, CpuInstruction::Jmp { target: 0 }];
    assert!(matches!(
        cpu_loop.load_and_run(&infinite),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));

    // Adversarial 2: acesso fora dos limites da memória de guest -> PolicyDenied fail-closed
    let mut cpu_oob = Lab11CpuEmulator::new(cfg).unwrap();
    let oob_program = vec![
        CpuInstruction::LoadImm { rd: 0, imm: 99 },
        CpuInstruction::LoadImm { rd: 1, imm: 252 }, // 252 + 8 > 256
        CpuInstruction::StoreMem { rs: 0, addr_reg: 1 },
        CpuInstruction::Halt,
    ];
    assert!(matches!(
        cpu_oob.load_and_run(&oob_program),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: opcode inválido no bytecode -> ExecutionFailed fail-closed
    let bad_bytecode = [0x01, 0x00, 0x00, 0x05, 0xFE, 0x00, 0x00, 0x00];
    assert!(matches!(
        Lab11CpuEmulator::decode_bytecode(&bad_bytecode),
        Err(UsfError::ExecutionFailed { .. })
    ));

    // Adversarial 4: índice de registrador fora de R0..R7 -> SchemaValidation fail-closed
    let mut cpu_bad_reg = Lab11CpuEmulator::new(cfg).unwrap();
    assert!(matches!(
        cpu_bad_reg.load_and_run(&[
            CpuInstruction::LoadImm { rd: 9, imm: 1 },
            CpuInstruction::Halt
        ]),
        Err(UsfError::SchemaValidation { .. })
    ));
}

// ============================================================================
// 4. LAB-23 (Scheduler): FIFO / RR / Priority+Aging anti-starvation e limites
// ============================================================================
#[test]
fn lab23_scheduler_anti_starvation_and_quantum_limits_fail_closed() {
    // Positivo 1: PriorityWithAging evita starvation de tarefa de baixa prioridade
    let cfg = SchedulerConfig {
        policy: SchedulerPolicy::PriorityWithAging,
        quantum_ticks: 2,
        max_quantum_ticks: 16,
        max_queue_len: 16,
        aging_threshold_ticks: 2,
        max_total_ticks: 500,
    };
    let mut sched = Lab23Scheduler::new(cfg).unwrap();
    sched
        .enqueue_task(ScheduledTaskSpec {
            task_id: "low-prio".to_string(),
            arrival_tick: 0,
            burst_ticks: 2,
            base_priority: 1,
        })
        .unwrap();
    for i in 0..4 {
        sched
            .enqueue_task(ScheduledTaskSpec {
                task_id: format!("high-{i}"),
                arrival_tick: i * 2,
                burst_ticks: 2,
                base_priority: 5,
            })
            .unwrap();
    }

    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = sched
        .snapshot_to_store(&mut store, "art-lab23-sched", "2026-12-27T15:03:00Z")
        .unwrap();
    assert_eq!(receipt.completed_tasks, 5);
    assert!(receipt.starvation_prevented);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let low_metrics = receipt
        .metrics
        .iter()
        .find(|m| m.task_id == "low-prio")
        .unwrap();
    assert!(low_metrics.aging_promotions >= 1);
    assert_eq!(
        low_metrics.turnaround_ticks,
        low_metrics.finish_tick - low_metrics.arrival_tick
    );
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: SchedulerReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);

    // Positivo 2: FIFO e RoundRobin determinísticos
    let mut rr = Lab23Scheduler::new(SchedulerConfig {
        policy: SchedulerPolicy::RoundRobin,
        quantum_ticks: 2,
        ..cfg
    })
    .unwrap();
    rr.enqueue_task(ScheduledTaskSpec {
        task_id: "t1".to_string(),
        arrival_tick: 0,
        burst_ticks: 3,
        base_priority: 1,
    })
    .unwrap();
    rr.enqueue_task(ScheduledTaskSpec {
        task_id: "t2".to_string(),
        arrival_tick: 0,
        burst_ticks: 2,
        base_priority: 1,
    })
    .unwrap();
    let rr_rec = rr.run_to_completion().unwrap();
    assert_eq!(rr_rec.dispatch_order, vec!["t1", "t2", "t1"]);
    assert_eq!(rr_rec.total_ticks, 5);

    // Adversarial 1: quantum == 0 ou quantum > max_quantum_ticks -> SchemaValidation
    assert!(matches!(
        Lab23Scheduler::new(SchedulerConfig {
            quantum_ticks: 0,
            ..cfg
        }),
        Err(UsfError::SchemaValidation { .. })
    ));
    assert!(matches!(
        Lab23Scheduler::new(SchedulerConfig {
            quantum_ticks: 32,
            max_quantum_ticks: 16,
            ..cfg
        }),
        Err(UsfError::SchemaValidation { .. })
    ));

    // Adversarial 2: estouro do limite de fila -> ResourceBudgetExceeded
    let mut small = Lab23Scheduler::new(SchedulerConfig {
        policy: SchedulerPolicy::Fifo,
        max_queue_len: 1,
        ..cfg
    })
    .unwrap();
    small
        .enqueue_task(ScheduledTaskSpec {
            task_id: "only-one".to_string(),
            arrival_tick: 0,
            burst_ticks: 1,
            base_priority: 1,
        })
        .unwrap();
    assert!(matches!(
        small.enqueue_task(ScheduledTaskSpec {
            task_id: "overflow-task".to_string(),
            arrival_tick: 0,
            burst_ticks: 1,
            base_priority: 1,
        }),
        Err(UsfError::ResourceBudgetExceeded { .. })
    ));
}

// ============================================================================
// 5. LAB-25 (Hypervisor): isolamento de vCPUs/EPT, traps e FhsMountPolicy estrito
// ============================================================================
#[test]
fn lab25_hypervisor_vcpu_isolation_and_fhs_fail_closed() {
    let mut hv = Lab25Hypervisor::new(HypervisorConfig::default()).unwrap();
    hv.create_vcpu(0).unwrap();
    hv.create_vcpu(1).unwrap();

    // Positivo 1: mapeamento isolado de páginas EPT/NPT por vCPU e tradução válida
    hv.map_guest_page(
        0,
        1,
        10,
        GuestPagePerms {
            read: true,
            write: true,
            execute: false,
        },
    )
    .unwrap();
    hv.map_guest_page(
        1,
        1,
        20,
        GuestPagePerms {
            read: true,
            write: false,
            execute: true,
        },
    )
    .unwrap();
    let host_addr_0 = hv
        .translate_guest_addr(0, 4096 + 128, GuestAccessKind::Write)
        .unwrap();
    assert_eq!(host_addr_0, 10 * 4096 + 128);
    let host_addr_1 = hv
        .translate_guest_addr(1, 4096 + 64, GuestAccessKind::Execute)
        .unwrap();
    assert_eq!(host_addr_1, 20 * 4096 + 64);

    // Adversarial 1: tentativa de aliasing de host_pfn entre vCPUs distintas -> PolicyDenied
    assert!(matches!(
        hv.map_guest_page(
            1,
            2,
            10, // já pertence à vCPU 0!
            GuestPagePerms {
                read: true,
                write: false,
                execute: false,
            },
        ),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 2: violação de permissão EPT (Write em página RO da vCPU 1) -> VM-exit + PolicyDenied
    assert!(matches!(
        hv.step_vcpu(
            1,
            &GuestInstruction::GuestMemAccess {
                guest_addr: 4096,
                access: GuestAccessKind::Write,
            }
        ),
        Err(UsfError::PolicyDenied { .. })
    ));

    // Adversarial 3: instrução privilegiada no guest -> trapping fail-closed com registro de VM-exit
    assert!(matches!(
        hv.step_vcpu(
            0,
            &GuestInstruction::Privileged {
                opcode: "CR3_WRITE".to_string(),
            }
        ),
        Err(UsfError::PolicyDenied { .. })
    ));
    assert_eq!(hv.vm_exits().len(), 2);

    // Verificação do FhsMountPolicy estrito do LAB-25:
    // /root: DENY, /boot: RO_DIGEST_VERIFIED, /dev: ALLOWLIST_MINIMAL
    let fhs = Lab25Hypervisor::fhs_mount_policy();
    fhs.validate(TrustZone::Z2).unwrap();
    assert_eq!(fhs.root, RootMountMode::Deny);
    assert_eq!(fhs.boot, BootMountMode::RoDigestVerified);
    assert_eq!(fhs.dev, DevMountMode::AllowlistMinimal);

    // /root sempre negado
    assert!(matches!(
        fhs.check_access(
            &FhsAccessRequest {
                path: "/root/secret".to_string(),
                operation: FhsAccessOp::Read,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            },
            false,
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));
    // /boot exige digest SHA-256 para leitura e proíbe escrita
    assert!(matches!(
        fhs.check_access(
            &FhsAccessRequest {
                path: "/boot/vmlinuz".to_string(),
                operation: FhsAccessOp::Read,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            },
            false,
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));
    assert!(matches!(
        fhs.check_access(
            &FhsAccessRequest {
                path: "/boot/vmlinuz".to_string(),
                operation: FhsAccessOp::Write,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: Some(sha256_digest(b"kernel")),
            },
            false,
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));
    fhs.check_access(
        &FhsAccessRequest {
            path: "/boot/vmlinuz".to_string(),
            operation: FhsAccessOp::Read,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: Some(sha256_digest(b"kernel")),
        },
        false,
    )
    .unwrap();
    // /dev permite apenas ALLOWLIST_MINIMAL (/dev/null ok, /dev/sda negado)
    fhs.check_access(
        &FhsAccessRequest {
            path: "/dev/null".to_string(),
            operation: FhsAccessOp::DeviceIo,
            actor_is_root: false,
            caller_zone: TrustZone::Z2,
            artifact_digest: None,
        },
        false,
    )
    .unwrap();
    assert!(matches!(
        fhs.check_access(
            &FhsAccessRequest {
                path: "/dev/sda".to_string(),
                operation: FhsAccessOp::DeviceIo,
                actor_is_root: false,
                caller_zone: TrustZone::Z2,
                artifact_digest: None,
            },
            false,
        ),
        Err(UsfError::FhsMountDenied { .. })
    ));

    // Persistência no ArtifactStore + EVC PASS
    let mut store = ArtifactStore::new();
    let (receipt, ac, evc) = hv
        .snapshot_to_store(&mut store, "art-lab25-hv", "2026-12-27T15:04:00Z")
        .unwrap();
    assert!(receipt.ept_isolation_verified);
    assert_eq!(receipt.vcpu_count, 2);
    assert_eq!(receipt.trapped_vmexits, 2);
    assert_eq!(evc.verdict, EvidenceVerdict::Pass);
    let stored = store.get(&ac.content_digest).unwrap();
    let parsed: HypervisorReceipt = parse_closed_json(&stored.canonical_bytes).unwrap();
    assert_eq!(parsed, receipt);
}

// ============================================================================
// 6. E2E Bloco F8: orquestração dos 5 laboratórios (15 -> 20/25) via ExecutionBroker
// ============================================================================
#[test]
fn e2e_f8_five_labs_orchestrated_via_execution_broker() {
    let mut store = ArtifactStore::new();
    let mut policy = PolicyEngine::new();
    let mut broker = ExecutionBroker::new("broker-f8-e2e", "usf-f8-e2e-broker-secret");

    let bin_09 = store
        .store_payload(
            "bin-lab09",
            b"usf-lab09-blockchain-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab09Blockchain::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:00:00Z",
        )
        .unwrap();
    let bin_10 = store
        .store_payload(
            "bin-lab10",
            b"usf-lab10-educational-cipher-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab10EducationalCipher::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:00:00Z",
        )
        .unwrap();
    let bin_11 = store
        .store_payload(
            "bin-lab11",
            b"usf-lab11-cpu-emulator-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab11CpuEmulator::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:00:00Z",
        )
        .unwrap();
    let bin_23 = store
        .store_payload(
            "bin-lab23",
            b"usf-lab23-scheduler-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab23Scheduler::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:00:00Z",
        )
        .unwrap();
    let bin_25 = store
        .store_payload(
            "bin-lab25",
            b"usf-lab25-hypervisor-v0.1.0",
            CanonicalizationMode::RawBytes,
            "application/octet-stream",
            Lab25Hypervisor::COMPONENT_ID,
            Vec::new(),
            "2026-12-27T15:00:00Z",
        )
        .unwrap();

    let ucc_09 = Lab09Blockchain::ucc(bin_09.content_digest);
    let ucc_10 = Lab10EducationalCipher::ucc(bin_10.content_digest);
    let ucc_11 = Lab11CpuEmulator::ucc(bin_11.content_digest);
    let ucc_23 = Lab23Scheduler::ucc(bin_23.content_digest);
    let ucc_25 = Lab25Hypervisor::ucc(bin_25.content_digest);

    let manifests = vec![
        Lab09Blockchain::manifest(canonical_struct_digest(&ucc_09).unwrap()),
        Lab10EducationalCipher::manifest(canonical_struct_digest(&ucc_10).unwrap()),
        Lab11CpuEmulator::manifest(canonical_struct_digest(&ucc_11).unwrap()),
        Lab23Scheduler::manifest(canonical_struct_digest(&ucc_23).unwrap()),
        Lab25Hypervisor::manifest(canonical_struct_digest(&ucc_25).unwrap()),
    ];
    let components = vec![
        ucc_09.clone(),
        ucc_10.clone(),
        ucc_11.clone(),
        ucc_23.clone(),
        ucc_25.clone(),
    ];

    // 1. Validar manifestos e UCCs no BuildOrchestrator
    let plan = BuildOrchestrator::new()
        .plan_build(&manifests, &components, &[], &BTreeMap::new(), &[])
        .unwrap();
    assert_eq!(
        plan.build_order,
        vec!["LAB-09", "LAB-10", "LAB-11", "LAB-23", "LAB-25"]
    );

    // 2. Executar LAB-09 via ExecutionBroker
    let (ec_09, lc_09) = issue_f8_ec(
        &mut broker,
        &mut policy,
        &ucc_09,
        Lab09Blockchain::fhs_mount_policy(),
        "idem-f8-e2e-lab09-01",
    );
    let out_09 = invoke_component_guarded(
        &mut broker,
        Some(&ec_09),
        &lc_09,
        &sample_event("idem-f8-e2e-lab09-01", &sha256_digest(b"chain-e2e"), 1),
        || {
            let mut chain =
                Lab09Blockchain::new(BlockchainConfig::default(), "2026-12-27T15:00:00Z")?;
            chain.append_block(
                vec![BlockchainTx {
                    tx_id: "tx-e2e-1".to_string(),
                    sender: "a".to_string(),
                    recipient: "b".to_string(),
                    amount: 10,
                    nonce: 1,
                    payload: "f8".to_string(),
                }],
                "2026-12-27T15:00:01Z",
            )?;
            let (rec, ac, evc) =
                chain.snapshot_to_store(&mut store, "art-e2e-lab09", "2026-12-27T15:00:02Z")?;
            assert!(rec.integrity_verified);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_09.output_bytes).unwrap())
        .is_ok());

    // 3. Executar LAB-10 (escopo Lab) via ExecutionBroker
    let (ec_10, lc_10) = issue_f8_ec(
        &mut broker,
        &mut policy,
        &ucc_10,
        Lab10EducationalCipher::fhs_mount_policy(),
        "idem-f8-e2e-lab10-01",
    );
    let out_10 = invoke_component_guarded(
        &mut broker,
        Some(&ec_10),
        &lc_10,
        &sample_event("idem-f8-e2e-lab10-01", &sha256_digest(b"cipher-e2e"), 1),
        || {
            let cipher = Lab10EducationalCipher::new(EducationalCipherConfig::default())?;
            let (rec, ac, evc) = cipher.execute_to_store(
                ExecutionScope::Lab,
                b"chave-e2e-lab10-16b!",
                b"nonce-12byte",
                b"payload-e2e-f8",
                &mut store,
                "art-e2e-lab10",
                "2026-12-27T15:00:03Z",
            )?;
            assert!(!rec.production_crypto_allowed);
            assert!(rec.roundtrip_verified);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_10.output_bytes).unwrap())
        .is_ok());

    // 4. Executar LAB-11 via ExecutionBroker
    let (ec_11, lc_11) = issue_f8_ec(
        &mut broker,
        &mut policy,
        &ucc_11,
        Lab11CpuEmulator::fhs_mount_policy(),
        "idem-f8-e2e-lab11-01",
    );
    let out_11 = invoke_component_guarded(
        &mut broker,
        Some(&ec_11),
        &lc_11,
        &sample_event("idem-f8-e2e-lab11-01", &sha256_digest(b"cpu-e2e"), 1),
        || {
            let mut cpu = Lab11CpuEmulator::new(CpuEmulatorConfig::default())?;
            cpu.load_and_run(&[
                CpuInstruction::LoadImm { rd: 0, imm: 21 },
                CpuInstruction::Add { rd: 0, rs: 0 },
                CpuInstruction::Halt,
            ])?;
            let (rec, ac, evc) =
                cpu.snapshot_to_store(&mut store, "art-e2e-lab11", "2026-12-27T15:00:04Z")?;
            assert_eq!(rec.registers[0], 42);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_11.output_bytes).unwrap())
        .is_ok());

    // 5. Executar LAB-23 via ExecutionBroker
    let (ec_23, lc_23) = issue_f8_ec(
        &mut broker,
        &mut policy,
        &ucc_23,
        Lab23Scheduler::fhs_mount_policy(),
        "idem-f8-e2e-lab23-01",
    );
    let out_23 = invoke_component_guarded(
        &mut broker,
        Some(&ec_23),
        &lc_23,
        &sample_event("idem-f8-e2e-lab23-01", &sha256_digest(b"sched-e2e"), 1),
        || {
            let mut sched = Lab23Scheduler::new(SchedulerConfig::default())?;
            sched.enqueue_task(ScheduledTaskSpec {
                task_id: "e2e-task".to_string(),
                arrival_tick: 0,
                burst_ticks: 2,
                base_priority: 2,
            })?;
            let (rec, ac, evc) =
                sched.snapshot_to_store(&mut store, "art-e2e-lab23", "2026-12-27T15:00:05Z")?;
            assert_eq!(rec.completed_tasks, 1);
            assert_eq!(evc.verdict, EvidenceVerdict::Pass);
            Ok(ac.content_digest.into_bytes())
        },
    )
    .unwrap();
    assert!(store
        .get(&String::from_utf8(out_23.output_bytes).unwrap())
        .is_ok());

    // 6. Executar LAB-25 via ExecutionBroker com verificação FhsMountPolicy (/boot + /dev allowlist)
    let (ec_25, lc_25) = issue_f8_ec(
        &mut broker,
        &mut policy,
        &ucc_25,
        Lab25Hypervisor::fhs_mount_policy(),
        "idem-f8-e2e-lab25-01",
    );
    let out_25 = broker
        .execute_with_fhs_checks(
            &ec_25,
            &lc_25,
            &sample_event("idem-f8-e2e-lab25-01", &sha256_digest(b"hv-e2e"), 1),
            &policy,
            &[
                FhsAccessRequest {
                    path: "/boot/vmlinuz-arkhe".to_string(),
                    operation: FhsAccessOp::Read,
                    actor_is_root: false,
                    caller_zone: TrustZone::Z2,
                    artifact_digest: Some(sha256_digest(b"vmlinuz-arkhe")),
                },
                FhsAccessRequest {
                    path: "/dev/null".to_string(),
                    operation: FhsAccessOp::DeviceIo,
                    actor_is_root: false,
                    caller_zone: TrustZone::Z2,
                    artifact_digest: None,
                },
            ],
            None,
            || {
                let mut hv = Lab25Hypervisor::new(HypervisorConfig::default())?;
                hv.create_vcpu(0)?;
                hv.map_guest_page(
                    0,
                    0,
                    5,
                    GuestPagePerms {
                        read: true,
                        write: true,
                        execute: false,
                    },
                )?;
                let _ = hv.step_vcpu(0, &GuestInstruction::Compute { ticks: 4 })?;
                let (rec, ac, evc) =
                    hv.snapshot_to_store(&mut store, "art-e2e-lab25", "2026-12-27T15:00:06Z")?;
                assert!(rec.ept_isolation_verified);
                assert_eq!(evc.verdict, EvidenceVerdict::Pass);
                Ok(ac.content_digest.into_bytes())
            },
        )
        .unwrap();
    assert!(store
        .get(&String::from_utf8(out_25.output_bytes).unwrap())
        .is_ok());

    // 7. Rejeição fail-closed de campos desconhecidos em todos os recibos fechados do Bloco F8
    assert!(parse_closed_json::<BlockchainReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<EducationalCipherReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<CpuEmulatorReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<SchedulerReceipt>(br#"{"extra_field":true}"#).is_err());
    assert!(parse_closed_json::<HypervisorReceipt>(br#"{"extra_field":true}"#).is_err());

    // 8. Confirma 5 laboratórios distintos no Bloco F8 (15 -> 20/25 laboratórios verificados)
    let lab_ids: BTreeSet<&str> = manifests.iter().map(|m| m.lab_id.as_str()).collect();
    assert_eq!(lab_ids.len(), 5);
}
