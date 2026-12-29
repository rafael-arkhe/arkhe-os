//! Testes consumidores E2E do binário `arkhe-fpv-gate` e da biblioteca `arkhe_fpv_gate`.
//!
//! Valida:
//! - Parsing estrito F0.1 (`USF-CANON-1` + `deny_unknown_fields`): rejeita chaves desconhecidas
//!   (raiz e subestruturas), chaves JSON duplicadas, floats, strings fora de NFC, BOM UTF-8 e vazio;
//! - Faixas técnicas de motor KV, empuxo-peso, tensão LiPo e desbalanceamento;
//! - Todas as 8 etapas obrigatórias e todas as 6 travas de segurança FPV.

use std::process::Command;

use arkhe_fpv_gate::{
    FpvGateDecision, FpvGateVerdict, FpvStageId, SafetyLockId, FPV_GATE_SCHEMA_VERSION,
};
use serde_json::{json, Value};
use tempfile::NamedTempFile;

fn valid_manifest_value() -> Value {
    json!({
        "schema_version": FPV_GATE_SCHEMA_VERSION,
        "build_id": "arkhe-fpv-5in-6s-001",
        "airframe_class": "five_inch6s",
        "flight_profile": "freestyle",
        "all_up_weight_grams": 680,
        "battery_cells": 6,
        "motor_kv": 1950,
        "thrust_to_weight_milli": 6500,
        "vtx_system": "dji_o4",
        "goggles_system": "dji_o4",
        "frame_material": "carbon_fiber",
        "mounts_material": "tpu",
        "fc_firmware": "betaflight",
        "esc_firmware": "bluejay",
        "radio": {
            "protocol": "crsf",
            "channel_order": "aetr",
            "tx_major_version": 3,
            "rx_major_version": 3
        },
        "stages": {
            "mechanical_assembly_done": true,
            "soldering_done": true,
            "fc_and_esc_setup_done": true
        },
        "bench_locks": {
            "props_removed_on_bench": true,
            "props_installed_only_at_field": true,
            "continuity_short_beep_only": true,
            "continuous_short_detected": false,
            "smoke_stopper_used": true,
            "smoke_stopper_tripped": false,
            "vtx_antenna_attached_before_power": true,
            "aux1_arm_configured": true,
            "tx_power_off_tested": true,
            "all_motors_stopped_on_failsafe": true
        },
        "lipo_telemetry": {
            "cell_count": 6,
            "current_cell_voltage_mv": 4180,
            "min_cell_voltage_mv": 4160,
            "landing_cell_voltage_mv": 3500,
            "storage_cell_voltage_mv": 3800,
            "max_cell_delta_mv": 20,
            "balanced_charging_verified": true,
            "fireproof_bag_or_surface_used": true,
            "no_swelling_or_damage": true
        },
        "regulatory": {
            "local_rules_verified": true,
            "aircraft_registered": true,
            "registration_id": "PR-ARKHE-001",
            "fpv_goggles_used": true,
            "visual_observer_assigned": true
        },
        "flight_ops": {
            "simulator_minutes_completed": 600,
            "initial_flight_mode": "angle",
            "post_crash_sequence": ["disarm", "disconnect_lipo", "inspect"]
        }
    })
}

fn run_cli_raw(raw_payload: &str, format: &str) -> (i32, String, String) {
    let file = NamedTempFile::new().expect("criar arquivo temporário de manifesto");
    std::fs::write(file.path(), raw_payload).expect("gravar payload de teste");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-fpv-gate"))
        .args([
            "validate",
            "--manifest",
            file.path().to_str().expect("caminho UTF-8 válido"),
            "--format",
            format,
        ])
        .output()
        .expect("executar binário arkhe-fpv-gate");

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

fn run_cli_json(manifest: &Value) -> (i32, FpvGateVerdict) {
    let raw = serde_json::to_string(manifest).expect("serializar manifesto válido");
    let (code, stdout, stderr) = run_cli_raw(&raw, "json");
    assert!(
        stderr.is_empty(),
        "não esperado erro em stderr para manifesto bem formado; stderr={stderr}"
    );
    let verdict: FpvGateVerdict =
        serde_json::from_str(&stdout).expect("stdout deve conter FpvGateVerdict JSON válido");
    (code, verdict)
}

fn assert_stage_failed(verdict: &FpvGateVerdict, stage: FpvStageId, expected_code: &str) {
    assert_eq!(verdict.decision, FpvGateDecision::Rejected);
    assert_eq!(verdict.stages.len(), 8);
    assert_eq!(verdict.safety_locks.len(), 6);
    let outcome = verdict
        .stages
        .iter()
        .find(|s| s.stage == stage)
        .expect("etapa deve estar presente no veredito");
    assert!(
        !outcome.passed,
        "etapa {stage:?} deveria falhar; veredito={verdict:?}"
    );
    assert!(
        outcome.violation_codes.iter().any(|c| c == expected_code),
        "código `{expected_code}` ausente em {stage:?}: {:?}",
        outcome.violation_codes
    );
}

fn assert_lock_failed(verdict: &FpvGateVerdict, lock: SafetyLockId, expected_code: &str) {
    assert_eq!(verdict.decision, FpvGateDecision::Rejected);
    let outcome = verdict
        .safety_locks
        .iter()
        .find(|l| l.lock == lock)
        .expect("trava deve estar presente no veredito");
    assert!(
        !outcome.passed,
        "trava {lock:?} deveria falhar; veredito={verdict:?}"
    );
    assert!(
        outcome.violation_codes.iter().any(|c| c == expected_code),
        "código `{expected_code}` ausente na trava {lock:?}: {:?}",
        outcome.violation_codes
    );
}

#[test]
fn cli_approves_valid_5inch_6s_freestyle_manifest_and_text_output() {
    let manifest = valid_manifest_value();
    let (code, verdict) = run_cli_json(&manifest);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);
    assert_eq!(verdict.stages.len(), 8);
    assert_eq!(verdict.safety_locks.len(), 6);
    assert!(verdict.stages.iter().all(|s| s.passed));
    assert!(verdict.safety_locks.iter().all(|l| l.passed));
    assert!(verdict.violations.is_empty());

    let raw = serde_json::to_string(&manifest).expect("serializar manifesto");
    let (text_code, stdout, stderr) = run_cli_raw(&raw, "text");
    assert_eq!(text_code, 0);
    assert!(stderr.is_empty());
    assert!(stdout.contains("APROVADO"));
    assert!(stdout.contains("Etapas aprovadas: 8/8"));
    assert!(stdout.contains("Travas obrigatórias aprovadas: 6/6"));
}

#[test]
fn cli_approves_valid_5inch_4s_7inch_6s_and_sub250g_profiles() {
    // 5" 4S cruise
    let mut m4s = valid_manifest_value();
    m4s["airframe_class"] = json!("five_inch4s");
    m4s["flight_profile"] = json!("cruise");
    m4s["battery_cells"] = json!(4);
    m4s["motor_kv"] = json!(2550);
    m4s["thrust_to_weight_milli"] = json!(2500);
    m4s["lipo_telemetry"]["cell_count"] = json!(4);
    let (code, verdict) = run_cli_json(&m4s);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // 7" 6S longo alcance (cruise)
    let mut m7 = valid_manifest_value();
    m7["airframe_class"] = json!("seven_inch6s");
    m7["flight_profile"] = json!("cruise");
    m7["motor_kv"] = json!(1300);
    m7["thrust_to_weight_milli"] = json!(2200);
    let (code, verdict) = run_cli_json(&m7);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // Sub-250g sem óculos FPV e sem registro obrigatório
    let mut sub250 = valid_manifest_value();
    sub250["all_up_weight_grams"] = json!(249);
    sub250["regulatory"]["aircraft_registered"] = json!(false);
    sub250["regulatory"]["registration_id"] = json!(null);
    sub250["regulatory"]["fpv_goggles_used"] = json!(false);
    sub250["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&sub250);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);
}

#[test]
fn cli_rejects_f01_unknown_fields_in_root_and_nested_structs() {
    type Mutator = fn(&mut Value);
    let cases: [(&str, Mutator); 6] = [
        ("raiz", |v| {
            v["campo_desconhecido"] = json!(true);
        }),
        ("bench_locks", |v| {
            v["bench_locks"]["bypass_lock"] = json!(true);
        }),
        ("lipo_telemetry", |v| {
            v["lipo_telemetry"]["extra_sensor"] = json!(123);
        }),
        ("radio", |v| {
            v["radio"]["unknown_band"] = json!("915mhz");
        }),
        ("regulatory", |v| {
            v["regulatory"]["waiver_override"] = json!(true);
        }),
        ("flight_ops", |v| {
            v["flight_ops"]["skip_simulator"] = json!(true);
        }),
    ];

    for (label, mutate) in cases {
        let mut manifest = valid_manifest_value();
        mutate(&mut manifest);
        let raw = serde_json::to_string(&manifest).expect("serializar payload mutado");
        let (code, stdout, stderr) = run_cli_raw(&raw, "json");
        assert_eq!(
            code, 1,
            "campo desconhecido em `{label}` deve retornar exit code 1 (F0.1 fail-closed)"
        );
        assert!(stdout.is_empty());
        assert!(
            stderr.contains("FAIL_CLOSED"),
            "stderr deve sinalizar FAIL_CLOSED para `{label}`: {stderr}"
        );
    }
}

#[test]
fn cli_rejects_f01_duplicate_keys_floats_non_nfc_bom_and_empty_input() {
    let base = serde_json::to_string(&valid_manifest_value()).expect("serializar manifesto");

    // 1. Chave duplicada na raiz
    let dup = base.replacen(
        "\"motor_kv\":1950",
        "\"motor_kv\":1950,\"motor_kv\":1950",
        1,
    );
    let (code, _, stderr) = run_cli_raw(&dup, "json");
    assert_eq!(code, 1, "chave duplicada deve falhar sob F0.1");
    assert!(stderr.contains("FAIL_CLOSED"));

    // 2. Ponto flutuante proibido sob USF-CANON-1 F0.1
    let float_payload = base.replacen("\"motor_kv\":1950", "\"motor_kv\":1950.5", 1);
    let (code, _, stderr) = run_cli_raw(&float_payload, "json");
    assert_eq!(code, 1, "número em ponto flutuante deve falhar sob F0.1");
    assert!(stderr.contains("FAIL_CLOSED"));

    // 3. String fora de NFC (NFD: 'e' + U+0301 em build_id)
    let non_nfc = base.replacen("arkhe-fpv-5in-6s-001", "arkhe\u{0065}\u{0301}-fpv", 1);
    let (code, _, stderr) = run_cli_raw(&non_nfc, "json");
    assert_eq!(code, 1, "string fora de NFC deve falhar sob F0.1");
    assert!(stderr.contains("FAIL_CLOSED"));

    // 4. BOM UTF-8
    let with_bom = format!("\u{FEFF}{base}");
    let (code, _, stderr) = run_cli_raw(&with_bom, "json");
    assert_eq!(code, 1, "BOM UTF-8 deve falhar sob F0.1");
    assert!(stderr.contains("FAIL_CLOSED"));

    // 5. Entrada vazia
    let (code, _, stderr) = run_cli_raw("   \n", "json");
    assert_eq!(code, 1, "entrada vazia deve falhar sob F0.1");
    assert!(stderr.contains("FAIL_CLOSED"));
}

#[test]
fn cli_enforces_stage1_compatibility_and_value_ranges() {
    // KV fora da faixa para 5" 6S (2500KV > 2100KV)
    let mut bad_kv = valid_manifest_value();
    bad_kv["motor_kv"] = json!(2500);
    let (code, verdict) = run_cli_json(&bad_kv);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_MOTOR_KV_OUT_OF_RANGE",
    );

    // Empuxo-peso abaixo de 5:1 para freestyle
    let mut low_tw = valid_manifest_value();
    low_tw["thrust_to_weight_milli"] = json!(4500);
    let (code, verdict) = run_cli_json(&low_tw);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_THRUST_TO_WEIGHT_TOO_LOW",
    );

    // Vídeo incompatível (DJI O4 vs Walksnail)
    let mut bad_video = valid_manifest_value();
    bad_video["goggles_system"] = json!("walksnail");
    let (code, verdict) = run_cli_json(&bad_video);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_VIDEO_SYSTEM_MISMATCH",
    );

    // Frame estrutural 5" em plástico rígido impresso
    let mut bad_frame = valid_manifest_value();
    bad_frame["frame_material"] = json!("rigid_printed_plastic");
    let (code, verdict) = run_cli_json(&bad_frame);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_RIGID_PLASTIC_5INCH_FRAME_FORBIDDEN",
    );

    // Suportes em plástico rígido em vez de TPU
    let mut bad_mounts = valid_manifest_value();
    bad_mounts["mounts_material"] = json!("rigid_plastic");
    let (code, verdict) = run_cli_json(&bad_mounts);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_MOUNTS_MATERIAL_MUST_BE_TPU",
    );

    // Peso zerado fora da faixa
    let mut zero_weight = valid_manifest_value();
    zero_weight["all_up_weight_grams"] = json!(0);
    let (code, verdict) = run_cli_json(&zero_weight);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_WEIGHT_OUT_OF_RANGE",
    );
}

#[test]
fn cli_enforces_stages_2_to_6_and_locks_l1_l2_l3() {
    // Etapa 2 incompleta
    let mut s2 = valid_manifest_value();
    s2["stages"]["mechanical_assembly_done"] = json!(false);
    let (code, verdict) = run_cli_json(&s2);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage2MechanicalAssembly,
        "FPV_STAGE2_MECHANICAL_INCOMPLETE",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_STAGE8_PRIOR_STAGE_FAILED",
    );

    // Trava L1: hélices presentes na bancada (falha Etapas 2, 5, 7 e Trava L1)
    let mut l1_bench = valid_manifest_value();
    l1_bench["bench_locks"]["props_removed_on_bench"] = json!(false);
    let (code, verdict) = run_cli_json(&l1_bench);
    assert_eq!(code, 2);
    assert_lock_failed(
        &verdict,
        SafetyLockId::L1PropsLast,
        "FPV_LOCK_L1_PROPS_ON_BENCH",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage5FirmwareAndEscSetup,
        "FPV_LOCK_L1_PROPS_ON_BENCH_MOTOR_TEST",
    );

    // Etapa 3 + Trava L2: curto contínuo detectado na continuidade
    let mut s3_short = valid_manifest_value();
    s3_short["bench_locks"]["continuous_short_detected"] = json!(true);
    let (code, verdict) = run_cli_json(&s3_short);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage3SolderingAndContinuity,
        "FPV_LOCK_L2_CONTINUOUS_SHORT_DETECTED",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L2SmokeStopperFirstPower,
        "FPV_LOCK_L2_CONTINUOUS_SHORT_DETECTED",
    );

    // Etapa 4 + Trava L2: sem smoke stopper
    let mut s4_smoke = valid_manifest_value();
    s4_smoke["bench_locks"]["smoke_stopper_used"] = json!(false);
    let (code, verdict) = run_cli_json(&s4_smoke);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage4FirstPowerSmokeStopper,
        "FPV_LOCK_L2_SMOKE_STOPPER_MISSING",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L2SmokeStopperFirstPower,
        "FPV_LOCK_L2_SMOKE_STOPPER_MISSING",
    );

    // Etapa 4 + Trava L3: VTX energizado sem antena
    let mut s4_vtx = valid_manifest_value();
    s4_vtx["bench_locks"]["vtx_antenna_attached_before_power"] = json!(false);
    let (code, verdict) = run_cli_json(&s4_vtx);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage4FirstPowerSmokeStopper,
        "FPV_LOCK_L3_VTX_WITHOUT_ANTENNA",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L3VtxAntennaAttached,
        "FPV_LOCK_L3_VTX_WITHOUT_ANTENNA",
    );

    // Etapa 5 incompleta
    let mut s5 = valid_manifest_value();
    s5["stages"]["fc_and_esc_setup_done"] = json!(false);
    let (code, verdict) = run_cli_json(&s5);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage5FirmwareAndEscSetup,
        "FPV_STAGE5_FC_ESC_SETUP_INCOMPLETE",
    );

    // Etapa 6: protocolo não CRSF, ordem não AETR e major ELRS divergente
    let mut s6 = valid_manifest_value();
    s6["radio"]["protocol"] = json!("sbus");
    s6["radio"]["channel_order"] = json!("taer");
    s6["radio"]["rx_major_version"] = json!(2);
    let (code, verdict) = run_cli_json(&s6);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage6RadioLinkAndChannelOrder,
        "FPV_STAGE6_RADIO_PROTOCOL_NOT_CRSF",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage6RadioLinkAndChannelOrder,
        "FPV_STAGE6_CHANNEL_ORDER_NOT_AETR",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage6RadioLinkAndChannelOrder,
        "FPV_STAGE6_ELRS_MAJOR_MISMATCH",
    );
}

#[test]
fn cli_enforces_stage7_failsafe_l4_and_lipo_l5_and_stage8_regulatory_l6() {
    // Trava L4: motores não pararam no failsafe
    let mut l4 = valid_manifest_value();
    l4["bench_locks"]["all_motors_stopped_on_failsafe"] = json!(false);
    let (code, verdict) = run_cli_json(&l4);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage7FailsafeAndLipoVerification,
        "FPV_LOCK_L4_MOTORS_DID_NOT_STOP",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L4FailsafeVerified,
        "FPV_LOCK_L4_MOTORS_DID_NOT_STOP",
    );

    // Trava L5: tensão mínima abaixo de 3.0 V/célula (2950 mV)
    let mut l5_under = valid_manifest_value();
    l5_under["lipo_telemetry"]["min_cell_voltage_mv"] = json!(2950);
    let (code, verdict) = run_cli_json(&l5_under);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage7FailsafeAndLipoVerification,
        "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
    );

    // Trava L5: tensão de armazenamento fora da faixa (~3.8 V/célula) e sem bolsa antichama
    let mut l5_storage = valid_manifest_value();
    l5_storage["lipo_telemetry"]["storage_cell_voltage_mv"] = json!(4150);
    l5_storage["lipo_telemetry"]["fireproof_bag_or_surface_used"] = json!(false);
    let (code, verdict) = run_cli_json(&l5_storage);
    assert_eq!(code, 2);
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_STORAGE_VOLTAGE_OUT_OF_RANGE",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_NO_FIREPROOF_CONTAINMENT",
    );

    // Etapa 8 + Trava L1: hélices instaladas antes do campo
    let mut l1_field = valid_manifest_value();
    l1_field["bench_locks"]["props_installed_only_at_field"] = json!(false);
    let (code, verdict) = run_cli_json(&l1_field);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_LOCK_L1_PROPS_NOT_LAST",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L1PropsLast,
        "FPV_LOCK_L1_PROPS_NOT_LAST",
    );

    // Etapa 8 + Trava L6: drone > 250g sem registro e voo FPV sem observador visual
    let mut l6 = valid_manifest_value();
    l6["regulatory"]["aircraft_registered"] = json!(false);
    l6["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&l6);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_LOCK_L6_REGISTRATION_REQUIRED",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_LOCK_L6_VISUAL_OBSERVER_REQUIRED",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L6RegulatoryCompliance,
        "FPV_LOCK_L6_REGISTRATION_REQUIRED",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L6RegulatoryCompliance,
        "FPV_LOCK_L6_VISUAL_OBSERVER_REQUIRED",
    );
}

#[test]
fn cli_parity_7inch_6s_kv_boundaries_1100_to_1500() {
    for (kv, should_approve) in [(1100, true), (1500, true), (1099, false), (1501, false)] {
        let mut m7 = valid_manifest_value();
        m7["airframe_class"] = json!("seven_inch6s");
        m7["flight_profile"] = json!("cruise");
        m7["battery_cells"] = json!(6);
        m7["motor_kv"] = json!(kv);
        m7["thrust_to_weight_milli"] = json!(2200);
        let (code, verdict) = run_cli_json(&m7);
        if should_approve {
            assert_eq!(code, 0, "7\" 6S com {kv}KV deveria aprovar");
            assert_eq!(verdict.decision, FpvGateDecision::Approved);
        } else {
            assert_eq!(code, 2, "7\" 6S com {kv}KV deveria rejeitar");
            assert_stage_failed(
                &verdict,
                FpvStageId::Stage1ArchitectureCompatibility,
                "FPV_MOTOR_KV_OUT_OF_RANGE",
            );
        }
    }
}

#[test]
fn cli_parity_tiny_whoop_micro_3_inch_and_racing_5_inch() {
    // tiny_whoop 1S aprovado (20000 KV) e rejeitado (9999 KV)
    let mut whoop = valid_manifest_value();
    whoop["airframe_class"] = json!("tiny_whoop");
    whoop["flight_profile"] = json!("cruise");
    whoop["all_up_weight_grams"] = json!(32);
    whoop["battery_cells"] = json!(1);
    whoop["motor_kv"] = json!(20_000);
    whoop["thrust_to_weight_milli"] = json!(3125);
    whoop["frame_material"] = json!("rigid_printed_plastic");
    whoop["mounts_material"] = json!("none_printed");
    whoop["lipo_telemetry"]["cell_count"] = json!(1);
    whoop["regulatory"]["aircraft_registered"] = json!(false);
    whoop["regulatory"]["registration_id"] = json!(null);
    whoop["regulatory"]["fpv_goggles_used"] = json!(false);
    whoop["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&whoop);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    whoop["motor_kv"] = json!(9999);
    let (code, verdict) = run_cli_json(&whoop);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_MOTOR_KV_OUT_OF_RANGE",
    );

    // micro_3_inch 4S aprovado (3800 KV) e rejeitado (4501 KV)
    let mut micro = valid_manifest_value();
    micro["airframe_class"] = json!("micro_3_inch");
    micro["flight_profile"] = json!("cruise");
    micro["all_up_weight_grams"] = json!(235);
    micro["battery_cells"] = json!(4);
    micro["motor_kv"] = json!(3800);
    micro["thrust_to_weight_milli"] = json!(5400);
    micro["lipo_telemetry"]["cell_count"] = json!(4);
    micro["regulatory"]["aircraft_registered"] = json!(false);
    micro["regulatory"]["registration_id"] = json!(null);
    micro["regulatory"]["fpv_goggles_used"] = json!(false);
    micro["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&micro);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    micro["motor_kv"] = json!(4501);
    let (code, verdict) = run_cli_json(&micro);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_MOTOR_KV_OUT_OF_RANGE",
    );

    // racing_5_inch exige >= 10:1 (10000m aprova; 9990m rejeita)
    let mut racing = valid_manifest_value();
    racing["airframe_class"] = json!("racing_5_inch");
    racing["flight_profile"] = json!("racing");
    racing["motor_kv"] = json!(1950);
    racing["thrust_to_weight_milli"] = json!(10_000);
    let (code, verdict) = run_cli_json(&racing);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    racing["thrust_to_weight_milli"] = json!(9990);
    let (code, verdict) = run_cli_json(&racing);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1ArchitectureCompatibility,
        "FPV_THRUST_TO_WEIGHT_TOO_LOW",
    );
}

#[test]
fn cli_parity_lipo_delta_damage_sub250_goggles_and_flight_ops() {
    // LiPo max_cell_delta_mv: 100 mV aprova; 101 mV rejeita; bateria danificada rejeita
    let mut delta_ok = valid_manifest_value();
    delta_ok["lipo_telemetry"]["max_cell_delta_mv"] = json!(100);
    let (code, verdict) = run_cli_json(&delta_ok);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    let mut delta_high = valid_manifest_value();
    delta_high["lipo_telemetry"]["max_cell_delta_mv"] = json!(101);
    let (code, verdict) = run_cli_json(&delta_high);
    assert_eq!(code, 2);
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_CELL_IMBALANCE_TOO_HIGH",
    );

    let mut damaged = valid_manifest_value();
    damaged["lipo_telemetry"]["no_swelling_or_damage"] = json!(false);
    let (code, verdict) = run_cli_json(&damaged);
    assert_eq!(code, 2);
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_DAMAGED_BATTERY",
    );

    // Sub-250g com óculos FPV exige observador visual
    let mut sub250_goggles = valid_manifest_value();
    sub250_goggles["all_up_weight_grams"] = json!(249);
    sub250_goggles["regulatory"]["aircraft_registered"] = json!(false);
    sub250_goggles["regulatory"]["registration_id"] = json!(null);
    sub250_goggles["regulatory"]["fpv_goggles_used"] = json!(true);
    sub250_goggles["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&sub250_goggles);
    assert_eq!(code, 2);
    assert_lock_failed(
        &verdict,
        SafetyLockId::L6RegulatoryCompliance,
        "FPV_LOCK_L6_VISUAL_OBSERVER_REQUIRED",
    );

    sub250_goggles["regulatory"]["visual_observer_assigned"] = json!(true);
    let (code, verdict) = run_cli_json(&sub250_goggles);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // Etapa 8: simulador zerado, modo inicial != angle e sequência pós-queda inválida
    let mut bad_ops = valid_manifest_value();
    bad_ops["flight_ops"]["simulator_minutes_completed"] = json!(0);
    bad_ops["flight_ops"]["initial_flight_mode"] = json!("acro");
    bad_ops["flight_ops"]["post_crash_sequence"] = json!(["inspect", "disarm", "disconnect_lipo"]);
    let (code, verdict) = run_cli_json(&bad_ops);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_STAGE8_SIMULATOR_PREFLIGHT_REQUIRED",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_STAGE8_INITIAL_FLIGHT_MODE_NOT_ANGLE",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndRegulatoryGate,
        "FPV_STAGE8_POST_CRASH_SEQUENCE_INVALID",
    );
}
