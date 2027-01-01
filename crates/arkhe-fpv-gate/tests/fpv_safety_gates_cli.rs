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
        "preflight_ops": {
            "simulator_hours_completed": 10,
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

    // 7" 6S longo alcance (cruise) com 1150KV (faixa padronizada 1100–1500KV, ref. ~1300KV)
    let mut m7 = valid_manifest_value();
    m7["airframe_class"] = json!("seven_inch6s");
    m7["flight_profile"] = json!("cruise");
    m7["motor_kv"] = json!(1150);
    m7["thrust_to_weight_milli"] = json!(2200);
    let (code, verdict) = run_cli_json(&m7);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // Tiny Whoop 1S ductado (plástico permitido em frame ductado)
    let mut whoop = valid_manifest_value();
    whoop["airframe_class"] = json!("tiny_whoop");
    whoop["flight_profile"] = json!("cruise");
    whoop["all_up_weight_grams"] = json!(32);
    whoop["battery_cells"] = json!(1);
    whoop["motor_kv"] = json!(22000);
    whoop["thrust_to_weight_milli"] = json!(2600);
    whoop["frame_material"] = json!("rigid_printed_plastic");
    whoop["mounts_material"] = json!("rigid_plastic");
    whoop["lipo_telemetry"]["cell_count"] = json!(1);
    whoop["regulatory"]["aircraft_registered"] = json!(false);
    whoop["regulatory"]["registration_id"] = json!(null);
    let (code, verdict) = run_cli_json(&whoop);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // Micro 3" 4S sub-250g LOS
    let mut micro3 = valid_manifest_value();
    micro3["airframe_class"] = json!("micro_3_inch");
    micro3["flight_profile"] = json!("cruise");
    micro3["all_up_weight_grams"] = json!(235);
    micro3["battery_cells"] = json!(4);
    micro3["motor_kv"] = json!(3800);
    micro3["thrust_to_weight_milli"] = json!(5400);
    micro3["lipo_telemetry"]["cell_count"] = json!(4);
    micro3["regulatory"]["aircraft_registered"] = json!(false);
    micro3["regulatory"]["registration_id"] = json!(null);
    micro3["regulatory"]["fpv_goggles_used"] = json!(false);
    micro3["regulatory"]["visual_observer_assigned"] = json!(false);
    let (code, verdict) = run_cli_json(&micro3);
    assert_eq!(code, 0);
    assert_eq!(verdict.decision, FpvGateDecision::Approved);

    // Racing 5" 6S com empuxo-peso >= 10:1
    let mut racing = valid_manifest_value();
    racing["airframe_class"] = json!("racing_5_inch");
    racing["flight_profile"] = json!("racing");
    racing["thrust_to_weight_milli"] = json!(10769);
    let (code, verdict) = run_cli_json(&racing);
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
fn cli_enforces_stages_1_to_3_compatibility_and_value_ranges() {
    // Etapa 3: KV fora da faixa para 5" 6S (2500KV > 2100KV)
    let mut bad_kv = valid_manifest_value();
    bad_kv["motor_kv"] = json!(2500);
    let (code, verdict) = run_cli_json(&bad_kv);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage3PowertrainAndThrust,
        "FPV_MOTOR_KV_OUT_OF_RANGE",
    );

    // Etapa 3: Empuxo-peso abaixo de 5:1 para freestyle
    let mut low_tw = valid_manifest_value();
    low_tw["thrust_to_weight_milli"] = json!(4500);
    let (code, verdict) = run_cli_json(&low_tw);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage3PowertrainAndThrust,
        "FPV_THRUST_TO_WEIGHT_TOO_LOW",
    );

    // Etapa 3: Racing 5" abaixo de 10:1
    let mut low_racing = valid_manifest_value();
    low_racing["airframe_class"] = json!("racing_5_inch");
    low_racing["flight_profile"] = json!("racing");
    low_racing["thrust_to_weight_milli"] = json!(9500);
    let (code, verdict) = run_cli_json(&low_racing);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage3PowertrainAndThrust,
        "FPV_THRUST_TO_WEIGHT_TOO_LOW",
    );

    // Etapa 2: Vídeo incompatível (DJI O4 vs Walksnail)
    let mut bad_video = valid_manifest_value();
    bad_video["goggles_system"] = json!("walksnail");
    let (code, verdict) = run_cli_json(&bad_video);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage2FrameAndVideo,
        "FPV_VIDEO_SYSTEM_MISMATCH",
    );

    // Etapa 2: Frame estrutural 5" em plástico rígido impresso
    let mut bad_frame = valid_manifest_value();
    bad_frame["frame_material"] = json!("rigid_printed_plastic");
    let (code, verdict) = run_cli_json(&bad_frame);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage2FrameAndVideo,
        "FPV_RIGID_PLASTIC_5INCH_FRAME_FORBIDDEN",
    );

    // Etapa 2: Suportes em plástico rígido em vez de TPU
    let mut bad_mounts = valid_manifest_value();
    bad_mounts["mounts_material"] = json!("rigid_plastic");
    let (code, verdict) = run_cli_json(&bad_mounts);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage2FrameAndVideo,
        "FPV_MOUNTS_MATERIAL_MUST_BE_TPU",
    );

    // Etapa 1: Peso zerado fora da faixa
    let mut zero_weight = valid_manifest_value();
    zero_weight["all_up_weight_grams"] = json!(0);
    let (code, verdict) = run_cli_json(&zero_weight);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage1MissionAndBom,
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
        FpvStageId::Stage2FrameAndVideo,
        "FPV_STAGE2_MECHANICAL_INCOMPLETE",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_PRIOR_STAGE_FAILED",
    );

    // Trava L1: hélices presentes na bancada (falha Etapas 4, 5 e Trava L1)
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
        FpvStageId::Stage4BenchSafety,
        "FPV_LOCK_L1_PROPS_ON_BENCH",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage5FirmwareAndFailsafe,
        "FPV_LOCK_L1_PROPS_ON_BENCH_MOTOR_TEST",
    );

    // Etapa 4 + Trava L2: curto contínuo detectado na continuidade
    let mut s4_short = valid_manifest_value();
    s4_short["bench_locks"]["continuous_short_detected"] = json!(true);
    let (code, verdict) = run_cli_json(&s4_short);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage4BenchSafety,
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
        FpvStageId::Stage4BenchSafety,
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
        FpvStageId::Stage4BenchSafety,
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
        FpvStageId::Stage5FirmwareAndFailsafe,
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
        FpvStageId::Stage6RadioLink,
        "FPV_STAGE6_RADIO_PROTOCOL_NOT_CRSF",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage6RadioLink,
        "FPV_STAGE6_CHANNEL_ORDER_NOT_AETR",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage6RadioLink,
        "FPV_STAGE6_ELRS_MAJOR_MISMATCH",
    );
}

#[test]
fn cli_enforces_stage5_failsafe_l4_stage7_lipo_l5_and_stage8_preflight_l6() {
    // Etapa 5 + Trava L4: motores não pararam no failsafe
    let mut l4 = valid_manifest_value();
    l4["bench_locks"]["all_motors_stopped_on_failsafe"] = json!(false);
    let (code, verdict) = run_cli_json(&l4);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage5FirmwareAndFailsafe,
        "FPV_LOCK_L4_MOTORS_DID_NOT_STOP",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L4FailsafeVerified,
        "FPV_LOCK_L4_MOTORS_DID_NOT_STOP",
    );

    // Etapa 7 + Trava L5: tensão mínima abaixo de 3.0 V/célula (2950 mV)
    let mut l5_under = valid_manifest_value();
    l5_under["lipo_telemetry"]["min_cell_voltage_mv"] = json!(2950);
    let (code, verdict) = run_cli_json(&l5_under);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage7LipoSafety,
        "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
    );
    assert_lock_failed(
        &verdict,
        SafetyLockId::L5LipoSafety,
        "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
    );

    // Etapa 7 + Trava L5: tensão de armazenamento fora da faixa (~3.8 V/célula) e sem bolsa antichama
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
        FpvStageId::Stage8PreflightAndPostCrash,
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
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_LOCK_L6_REGISTRATION_REQUIRED",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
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

    // Etapa 8: simulador zerado, modo inicial acro e sequência pós-queda inválida
    let mut preflight_bad = valid_manifest_value();
    preflight_bad["preflight_ops"]["simulator_hours_completed"] = json!(0);
    preflight_bad["preflight_ops"]["initial_flight_mode"] = json!("acro");
    preflight_bad["preflight_ops"]["post_crash_sequence"] =
        json!(["inspect", "disarm", "disconnect_lipo"]);
    let (code, verdict) = run_cli_json(&preflight_bad);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_SIMULATOR_HOURS_REQUIRED",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_INITIAL_FLIGHT_MODE_NOT_ANGLE",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_POST_CRASH_SEQUENCE_INVALID",
    );
}

fn deep_merge_json(base: &mut Value, patch: &Value) {
    if let (Some(base_map), Some(patch_map)) = (base.as_object_mut(), patch.as_object()) {
        for (key, value) in patch_map {
            match base_map.get_mut(key) {
                Some(existing) if existing.is_object() && value.is_object() => {
                    deep_merge_json(existing, value);
                }
                _ => {
                    base_map.insert(key.clone(), value.clone());
                }
            }
        }
    }
}

fn remove_json_path(root: &mut Value, path: &[Value]) {
    if path.is_empty() {
        return;
    }
    let mut current = root;
    for segment in &path[..path.len() - 1] {
        let key = segment
            .as_str()
            .expect("segmento de caminho deve ser string");
        current = current
            .as_object_mut()
            .expect("nó intermediário deve ser objeto JSON")
            .get_mut(key)
            .expect("chave intermediária deve existir");
    }
    let last_key = path[path.len() - 1]
        .as_str()
        .expect("último segmento de caminho deve ser string");
    let removed = current
        .as_object_mut()
        .expect("nó pai deve ser objeto JSON")
        .remove(last_key);
    assert!(
        removed.is_some(),
        "chave `{last_key}` deveria existir antes da remoção"
    );
}

fn run_python_validator_raw(raw_payload: &str) -> (i32, String, String) {
    let file = NamedTempFile::new().expect("criar arquivo temporário para validator.py");
    std::fs::write(file.path(), raw_payload).expect("gravar payload para validator.py");

    let validator_path =
        std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../aerial-fpv-labs/validator.py");

    let output = Command::new("python3")
        .arg(&validator_path)
        .arg(file.path())
        .output()
        .expect("executar aerial-fpv-labs/validator.py via python3");

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn differential_parity_between_arkhe_fpv_gate_and_python_validator() {
    let vectors_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../aerial-fpv-labs/fpv_differential_vectors.json");
    let raw_suite = std::fs::read_to_string(&vectors_path)
        .expect("ler aerial-fpv-labs/fpv_differential_vectors.json");
    let suite: Value =
        serde_json::from_str(&raw_suite).expect("parsear fpv_differential_vectors.json");

    let base_rust = &suite["base_rust_manifest"];
    let base_python = &suite["base_python_manifest"];
    let vectors = suite["vectors"]
        .as_array()
        .expect("campo `vectors` deve ser lista JSON");
    assert!(
        !vectors.is_empty(),
        "suíte diferencial deve conter ao menos um vetor"
    );

    for vector in vectors {
        let id = vector["id"].as_str().expect("id do vetor");
        let expected = vector["expected"].as_str().expect("expected do vetor");

        if expected == "parse_error" {
            let (rust_raw, py_raw) = if let (Some(needle), Some(replacement)) = (
                vector.get("duplicate_key_needle").and_then(Value::as_str),
                vector
                    .get("duplicate_key_replacement")
                    .and_then(Value::as_str),
            ) {
                (
                    serde_json::to_string_pretty(base_rust)
                        .expect("serializar base_rust")
                        .replacen(needle, replacement, 1),
                    serde_json::to_string_pretty(base_python)
                        .expect("serializar base_python")
                        .replacen(needle, replacement, 1),
                )
            } else {
                let mut rust_manifest = base_rust.clone();
                if let Some(patch) = vector.get("rust_patch") {
                    deep_merge_json(&mut rust_manifest, patch);
                }
                if let Some(paths) = vector.get("rust_remove_paths").and_then(Value::as_array) {
                    for path in paths {
                        remove_json_path(
                            &mut rust_manifest,
                            path.as_array().expect("caminho deve ser lista"),
                        );
                    }
                }
                let mut py_manifest = base_python.clone();
                if let Some(patch) = vector.get("python_patch") {
                    deep_merge_json(&mut py_manifest, patch);
                }
                if let Some(paths) = vector.get("python_remove_paths").and_then(Value::as_array) {
                    for path in paths {
                        remove_json_path(
                            &mut py_manifest,
                            path.as_array().expect("caminho deve ser lista"),
                        );
                    }
                }
                (
                    serde_json::to_string(&rust_manifest).expect("serializar rust_manifest"),
                    serde_json::to_string(&py_manifest).expect("serializar py_manifest"),
                )
            };

            let (rust_code, _, rust_stderr) = run_cli_raw(&rust_raw, "json");
            let (py_code, _, py_stderr) = run_python_validator_raw(&py_raw);
            assert_eq!(
                rust_code, 1,
                "vetor `{id}`: arkhe-fpv-gate deveria retornar parse_error (exit 1); stderr={rust_stderr}"
            );
            assert_eq!(
                py_code, 2,
                "vetor `{id}`: validator.py deveria retornar parse_error (exit 2); stderr={py_stderr}"
            );
            continue;
        }

        let mut rust_manifest = base_rust.clone();
        if let Some(patch) = vector.get("rust_patch") {
            deep_merge_json(&mut rust_manifest, patch);
        }
        let mut py_manifest = base_python.clone();
        if let Some(patch) = vector.get("python_patch") {
            deep_merge_json(&mut py_manifest, patch);
        }

        let (rust_code, rust_verdict) = run_cli_json(&rust_manifest);
        let py_raw = serde_json::to_string(&py_manifest).expect("serializar py_manifest");
        let (py_code, py_stdout, py_stderr) = run_python_validator_raw(&py_raw);
        assert!(
            py_stderr.is_empty(),
            "vetor `{id}`: erro inesperado em validator.py: {py_stderr}"
        );
        let py_report: Value =
            serde_json::from_str(&py_stdout).expect("stdout do validator.py deve ser JSON válido");

        match expected {
            "approved" => {
                assert_eq!(
                    rust_code, 0,
                    "vetor `{id}` deveria aprovar em Rust; veredito={rust_verdict:?}"
                );
                assert_eq!(rust_verdict.decision, FpvGateDecision::Approved);
                assert_eq!(
                    py_code, 0,
                    "vetor `{id}` deveria aprovar em Python; report={py_report}"
                );
                assert_eq!(py_report["passed"], json!(true));
            }
            "rejected" => {
                assert_eq!(
                    rust_code, 2,
                    "vetor `{id}` deveria rejeitar em Rust; veredito={rust_verdict:?}"
                );
                assert_eq!(rust_verdict.decision, FpvGateDecision::Rejected);
                assert_eq!(
                    py_code, 1,
                    "vetor `{id}` deveria rejeitar em Python; report={py_report}"
                );
                assert_eq!(py_report["passed"], json!(false));
            }
            other => panic!("valor inesperado em `expected`: {other}"),
        }
    }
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
                FpvStageId::Stage3PowertrainAndThrust,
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
        FpvStageId::Stage3PowertrainAndThrust,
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
        FpvStageId::Stage3PowertrainAndThrust,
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
        FpvStageId::Stage3PowertrainAndThrust,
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
    bad_ops["preflight_ops"]["simulator_hours_completed"] = json!(0);
    bad_ops["preflight_ops"]["initial_flight_mode"] = json!("acro");
    bad_ops["preflight_ops"]["post_crash_sequence"] =
        json!(["inspect", "disarm", "disconnect_lipo"]);
    let (code, verdict) = run_cli_json(&bad_ops);
    assert_eq!(code, 2);
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_SIMULATOR_HOURS_REQUIRED",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_INITIAL_FLIGHT_MODE_NOT_ANGLE",
    );
    assert_stage_failed(
        &verdict,
        FpvStageId::Stage8PreflightAndPostCrash,
        "FPV_STAGE8_POST_CRASH_SEQUENCE_INVALID",
    );
}

const VALID_5INCH_6S_DIFF_ALL: &str = "\
# Betaflight / STM32F405 (S405) 4.5.1
# board_name SPEEDYBEEF405V4
# arkhe-audit: props_off_failsafe_verified=true
batch start
defaults nosave

# feature
feature -RX_PARALLEL_PWM
feature RX_SERIAL
feature TELEMETRY

# serial
serial 0 1 115200 57600 0 115200
serial 1 64 115200 57600 0 115200
serial 3 131073 115200 57600 0 115200

# map
map AETR1234

# aux
aux 0 0 0 1700 2100 0 0
aux 1 1 1 1300 1700 0 0
aux 2 13 2 1700 2100 0 0

# master
set serialrx_provider = CRSF
set motor_pwm_protocol = DSHOT600
set dshot_bidir = ON
set motor_poles = 14
set failsafe_procedure = DROP
set vbat_min_cell_voltage = 350

profile 0
rateprofile 0
batch end
save
";

const VALID_ELRS_PROFILE_JSON: &str = r#"{
  "internal_rf": "CRSF",
  "channel_order": "AETR",
  "tx_version": "3.4.3",
  "rx_version": "3.3.2",
  "binding_phrase_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
  "packet_rate_hz": 250,
  "aux1_in_all_packets": true
}"#;

fn run_audit_flight_cli(diff_text: &str, radio_json: &str) -> (i32, String, String) {
    let diff_file = NamedTempFile::new().expect("criar arquivo temporário de diff Betaflight");
    let radio_file = NamedTempFile::new().expect("criar arquivo temporário de perfil ELRS");
    std::fs::write(diff_file.path(), diff_text).expect("gravar diff Betaflight");
    std::fs::write(radio_file.path(), radio_json).expect("gravar perfil ELRS");

    let output = Command::new(env!("CARGO_BIN_EXE_arkhe-fpv-gate"))
        .args([
            "audit-flight",
            "--diff",
            diff_file.path().to_str().expect("caminho UTF-8 válido"),
            "--radio",
            radio_file.path().to_str().expect("caminho UTF-8 válido"),
            "--format",
            "json",
        ])
        .output()
        .expect("executar binário arkhe-fpv-gate audit-flight");

    let code = output.status.code().unwrap_or(-1);
    let stdout = String::from_utf8_lossy(&output.stdout).into_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).into_owned();
    (code, stdout, stderr)
}

#[test]
fn stage5_betaflight_diff_last_write_wins_and_malformed_lines_fail_closed() {
    // Baseline válido aprova com exit code 0.
    let (code, stdout, stderr) =
        run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, VALID_ELRS_PROFILE_JSON);
    assert_eq!(code, 0, "baseline válido deve passar; stderr={stderr}");
    assert!(stderr.is_empty());
    let ok_report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("stdout deve ser FlightConfigAuditResult JSON válido");
    assert!(ok_report.passed);
    assert_eq!(ok_report.error_count, 0);

    // BF-BYPASS-01: last-write-wins por uart_id — redefinir serial 1 para function_mask=0
    // deve revogar o bitmask 64 (Serial RX) configurado anteriormente.
    let override_serial = format!("{VALID_5INCH_6S_DIFF_ALL}\nserial 1 0 115200 57600 0 115200\n");
    let (code, stdout, stderr) = run_audit_flight_cli(&override_serial, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 2,
        "revogação de serial RX deve reprovar; stderr={stderr}"
    );
    let report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!report.passed);
    assert!(
        report
            .failed_rule_ids
            .iter()
            .any(|id| id == "BF_SERIAL_RX_UART"),
        "esperado BF_SERIAL_RX_UART; obtido {:?}",
        report.failed_rule_ids
    );

    // BF-BYPASS-02: last-write-wins por slot_index — sobrescrever aux slot 0 com faixa
    // desabilitada (900..900) deve invalidar ARM em AUX1.
    let override_aux = format!("{VALID_5INCH_6S_DIFF_ALL}\naux 0 0 0 900 900 0 0\n");
    let (code, stdout, stderr) = run_audit_flight_cli(&override_aux, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 2,
        "sobrescrita de slot aux 0 deve reprovar; stderr={stderr}"
    );
    let report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!report.passed);
    assert!(
        report
            .failed_rule_ids
            .iter()
            .any(|id| id == "BF_AUX_ARM_AUX1"),
        "esperado BF_AUX_ARM_AUX1; obtido {:?}",
        report.failed_rule_ids
    );

    // BF-BYPASS-03: diretivas malformadas (serial/aux com inteiro inválido ou tokens ausentes,
    // set sem '=', feature vazia) devem falhar fail-closed com AuditErrorCode::BfParseError.
    let malformed_cases = [
        (
            "serial com inteiro inválido",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nserial 1 NAO_INT 115200 57600 0 115200\n"),
        ),
        (
            "serial com tokens insuficientes",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nserial 1 64 115200\n"),
        ),
        (
            "aux com inteiro inválido",
            format!("{VALID_5INCH_6S_DIFF_ALL}\naux 0 0 0 ABC 2100 0 0\n"),
        ),
        (
            "aux com contagem de tokens inválida",
            format!("{VALID_5INCH_6S_DIFF_ALL}\naux 0 0 0 1700 2100 0\n"),
        ),
        (
            "set sem atribuição",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nset failsafe_procedure\n"),
        ),
        ("BOM UTF-8", format!("\u{FEFF}{VALID_5INCH_6S_DIFF_ALL}")),
    ];

    for (label, bad_diff) in malformed_cases {
        let (code, stdout, stderr) = run_audit_flight_cli(&bad_diff, VALID_ELRS_PROFILE_JSON);
        assert_eq!(
            code, 1,
            "caso malformado `{label}` deve retornar exit code 1 (fail-closed)"
        );
        assert!(stdout.is_empty(), "stdout deve estar vazio para `{label}`");
        assert!(
            stderr.contains("BF_PARSE_ERROR"),
            "stderr deve reportar BF_PARSE_ERROR para `{label}`; stderr={stderr}"
        );
    }
}

#[test]
fn stage6_elrs_duplicate_and_case_colliding_keys_rejected() {
    // ELRS-BYPASS-04 (a): chave JSON duplicada exata no mesmo objeto.
    let duplicate_exact = r#"{
        "internal_rf": "CRSF",
        "channel_order": "AETR",
        "tx_version": "4.0.0",
        "tx_version": "3.4.3",
        "rx_version": "3.3.2",
        "binding_phrase_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "packet_rate_hz": 250,
        "aux1_in_all_packets": true
    }"#;
    let (code, stdout, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, duplicate_exact);
    assert_eq!(
        code, 1,
        "chave JSON duplicada exata deve falhar fail-closed"
    );
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("ELRS_DUPLICATE_KEY"),
        "esperado ELRS_DUPLICATE_KEY em stderr; obtido: {stderr}"
    );

    // ELRS-BYPASS-04 (b): colisão case-insensitive (ex.: `tx_version` + `TX_VERSION`).
    let case_colliding = r#"{
        "internal_rf": "CRSF",
        "channel_order": "AETR",
        "tx_version": "4.0.0",
        "TX_VERSION": "3.4.3",
        "rx_version": "3.3.2",
        "binding_phrase_sha256": "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
        "packet_rate_hz": 250,
        "aux1_in_all_packets": true
    }"#;
    let (code, stdout, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, case_colliding);
    assert_eq!(
        code, 1,
        "colisão case-insensitive de chaves JSON deve falhar fail-closed"
    );
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("ELRS_DUPLICATE_KEY"),
        "esperado ELRS_DUPLICATE_KEY em stderr; obtido: {stderr}"
    );

    // ELRS-BYPASS-04 (c): colisão de espaços + case-insensitive em segredo em texto claro
    // deve rejeitar sem vazar o valor do segredo em stdout ou stderr.
    let sentinel = "SUPER-SECRET-ELRS-PHRASE-NEVER-LEAK-777";
    let secret_collision = format!(
        r#"{{
        "internal_rf": "CRSF",
        "channel_order": "AETR",
        "tx_version": "3.4.3",
        "rx_version": "3.3.2",
        "binding_phrase": "{sentinel}",
        " BINDING_PHRASE ": "{sentinel}",
        "packet_rate_hz": 250,
        "aux1_in_all_packets": true
    }}"#
    );
    let (code, stdout, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, &secret_collision);
    assert_eq!(code, 1);
    assert!(stdout.is_empty());
    assert!(stderr.contains("ELRS_DUPLICATE_KEY"));
    assert!(!stderr.contains(sentinel), "segredo vazou em stderr!");

    // F0.1 estrito: ponto flutuante e campo desconhecido devem falhar fail-closed.
    let float_rate = VALID_ELRS_PROFILE_JSON.replace("250", "250.5");
    let (code, _, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, &float_rate);
    assert_eq!(code, 1);
    assert!(stderr.contains("ELRS_STRICT_PARSE_ERROR"));

    let unknown_field = VALID_ELRS_PROFILE_JSON.replace(
        "\"aux1_in_all_packets\": true",
        "\"aux1_in_all_packets\": true, \"bypass_flag\": true",
    );
    let (code, _, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, &unknown_field);
    assert_eq!(code, 1);
    assert!(stderr.contains("ELRS_STRICT_PARSE_ERROR"));

    // Piso ELRS >= 3.x: 2.5.0/2.5.0 deve reprovar ELRS_MAJOR_VERSION_MATCH mesmo com tx == rx.
    let legacy_2x = VALID_ELRS_PROFILE_JSON
        .replace("\"tx_version\": \"3.4.3\"", "\"tx_version\": \"2.5.0\"")
        .replace("\"rx_version\": \"3.3.2\"", "\"rx_version\": \"2.5.0\"");
    let (code, stdout, stderr) = run_audit_flight_cli(VALID_5INCH_6S_DIFF_ALL, &legacy_2x);
    assert_eq!(
        code, 2,
        "ELRS legado 2.5.0/2.5.0 deve reprovar sob piso >= 3.x; stderr={stderr}"
    );
    let legacy_report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!legacy_report.passed);
    assert!(!legacy_report.elrs_summary.major_version_match);
    assert!(
        legacy_report
            .failed_rule_ids
            .iter()
            .any(|id| id == "ELRS_MAJOR_VERSION_MATCH"),
        "esperado ELRS_MAJOR_VERSION_MATCH; obtido {:?}",
        legacy_report.failed_rule_ids
    );
}

#[test]
fn stage5_betaflight_diff_rejects_multi_arm_inverted_dir_always_armed_and_unsafe_vbat() {
    // BF-ARM-MULTI-01: dois slots ativos de ARM no mesmo canal AUX1.
    let multi_arm_same_aux = format!("{VALID_5INCH_6S_DIFF_ALL}\naux 3 0 0 1300 1700 0 0\n");
    let (code, stdout, stderr) = run_audit_flight_cli(&multi_arm_same_aux, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 2,
        "BF-ARM-MULTI-01 deve reprovar com exit code 2; stderr={stderr}"
    );
    let report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!report.passed);
    assert!(!report.betaflight_summary.arm_on_aux1);
    assert!(
        report
            .failed_rule_ids
            .iter()
            .any(|id| id == "BF_AUX_ARM_MULTIPLE_SLOTS"),
        "BF-ARM-MULTI-01 esperava BF_AUX_ARM_MULTIPLE_SLOTS; obtido {:?}",
        report.failed_rule_ids
    );

    // BF-ARM-MULTI-02: slot ARM válido em AUX1 + segundo slot ARM ativo em outro canal (AUX2).
    let multi_arm_other_aux = format!("{VALID_5INCH_6S_DIFF_ALL}\naux 3 0 1 1700 2100 0 0\n");
    let (code, stdout, stderr) =
        run_audit_flight_cli(&multi_arm_other_aux, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 2,
        "BF-ARM-MULTI-02 deve reprovar com exit code 2; stderr={stderr}"
    );
    let report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!report.passed);
    assert!(!report.betaflight_summary.arm_on_aux1);
    assert!(
        report
            .failed_rule_ids
            .iter()
            .any(|id| id == "BF_AUX_ARM_MULTIPLE_SLOTS"),
        "BF-ARM-MULTI-02 esperava BF_AUX_ARM_MULTIPLE_SLOTS; obtido {:?}",
        report.failed_rule_ids
    );

    // Controle LWW: limpar slot 0 (900..900) e redefinir ARM único válido em slot 3 deve aprovar.
    let lww_moved =
        format!("{VALID_5INCH_6S_DIFF_ALL}\naux 0 0 0 900 900 0 0\naux 3 0 0 1700 2100 0 0\n");
    let (code, stdout, stderr) = run_audit_flight_cli(&lww_moved, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 0,
        "LWW movendo ARM único para slot 3 deve aprovar; stderr={stderr}"
    );
    let ok_report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(ok_report.passed);
    assert!(ok_report.betaflight_summary.arm_on_aux1);

    // BF-ARM-RANGE-03: faixas always-armed cobrindo ambos os extremos [1000, 2000].
    for (label, arm_line) in [
        ("900..2100", "aux 0 0 0 900 2100 0 0"),
        ("1000..2000", "aux 0 0 0 1000 2000 0 0"),
        ("900..2000", "aux 0 0 0 900 2000 0 0"),
        ("1000..2100", "aux 0 0 0 1000 2100 0 0"),
    ] {
        let always_armed = VALID_5INCH_6S_DIFF_ALL.replace("aux 0 0 0 1700 2100 0 0", arm_line);
        let (code, stdout, stderr) = run_audit_flight_cli(&always_armed, VALID_ELRS_PROFILE_JSON);
        assert_eq!(
            code, 2,
            "BF-ARM-RANGE-03 ({label}) deve reprovar com exit code 2; stderr={stderr}"
        );
        let report: arkhe_fpv_gate::FlightConfigAuditResult =
            serde_json::from_str(&stdout).expect("JSON válido");
        assert!(!report.passed);
        assert!(!report.betaflight_summary.arm_on_aux1);
        assert!(
            report
                .failed_rule_ids
                .iter()
                .any(|id| id == "BF_AUX_ARM_ALWAYS_ARMED"),
            "BF-ARM-RANGE-03 ({label}) esperava BF_AUX_ARM_ALWAYS_ARMED; obtido {:?}",
            report.failed_rule_ids
        );
    }

    // BF-ARM-DIR-04: lógica invertida (dir=1) no slot ARM.
    let inverted_arm =
        VALID_5INCH_6S_DIFF_ALL.replace("aux 0 0 0 1700 2100 0 0", "aux 0 0 0 1700 2100 1 0");
    let (code, stdout, stderr) = run_audit_flight_cli(&inverted_arm, VALID_ELRS_PROFILE_JSON);
    assert_eq!(
        code, 2,
        "BF-ARM-DIR-04 deve reprovar com exit code 2; stderr={stderr}"
    );
    let report: arkhe_fpv_gate::FlightConfigAuditResult =
        serde_json::from_str(&stdout).expect("JSON válido");
    assert!(!report.passed);
    assert!(!report.betaflight_summary.arm_on_aux1);
    assert!(
        report
            .failed_rule_ids
            .iter()
            .any(|id| id == "BF_AUX_ARM_INVERTED_LOGIC"),
        "BF-ARM-DIR-04 esperava BF_AUX_ARM_INVERTED_LOGIC; obtido {:?}",
        report.failed_rule_ids
    );

    // Valor `dir` fora de {0, 1} deve falhar fail-closed no parser com BF_PARSE_ERROR.
    let invalid_dir =
        VALID_5INCH_6S_DIFF_ALL.replace("aux 0 0 0 1700 2100 0 0", "aux 0 0 0 1700 2100 2 0");
    let (code, stdout, stderr) = run_audit_flight_cli(&invalid_dir, VALID_ELRS_PROFILE_JSON);
    assert_eq!(code, 1, "dir=2 deve falhar no parser com exit code 1");
    assert!(stdout.is_empty());
    assert!(
        stderr.contains("BF_PARSE_ERROR"),
        "dir=2 deve reportar BF_PARSE_ERROR; stderr={stderr}"
    );

    // BF-VBAT-05: limites inseguros ou incoerentes de vbat_min_cell_voltage / vbat_warning_cell_voltage.
    let vbat_bad_cases = [
        (
            "min < 300 (250)",
            VALID_5INCH_6S_DIFF_ALL.replace(
                "set vbat_min_cell_voltage = 350",
                "set vbat_min_cell_voltage = 250",
            ),
        ),
        (
            "min > 380 (390)",
            VALID_5INCH_6S_DIFF_ALL.replace(
                "set vbat_min_cell_voltage = 350",
                "set vbat_min_cell_voltage = 390",
            ),
        ),
        (
            "warning < 330 (320)",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nset vbat_warning_cell_voltage = 320\n"),
        ),
        (
            "warning > 390 (400)",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nset vbat_warning_cell_voltage = 400\n"),
        ),
        (
            "warning < min (340 < 350)",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nset vbat_warning_cell_voltage = 340\n"),
        ),
        (
            "min não inteiro",
            VALID_5INCH_6S_DIFF_ALL.replace(
                "set vbat_min_cell_voltage = 350",
                "set vbat_min_cell_voltage = INVALID",
            ),
        ),
    ];
    for (label, bad_vbat_diff) in vbat_bad_cases {
        let (code, stdout, stderr) = run_audit_flight_cli(&bad_vbat_diff, VALID_ELRS_PROFILE_JSON);
        assert_eq!(
            code, 2,
            "BF-VBAT-05 ({label}) deve reprovar com exit code 2; stderr={stderr}"
        );
        let report: arkhe_fpv_gate::FlightConfigAuditResult =
            serde_json::from_str(&stdout).expect("JSON válido");
        assert!(!report.passed);
        assert!(
            report
                .failed_rule_ids
                .iter()
                .any(|id| id == "BF_VBAT_CELL_LIMITS"),
            "BF-VBAT-05 ({label}) esperava BF_VBAT_CELL_LIMITS; obtido {:?}",
            report.failed_rule_ids
        );
    }

    // Limites de borda válidos (min=300/warning=330 e warning == min=350) devem aprovar.
    for (label, ok_diff) in [
        (
            "min=300/warning=330",
            format!(
                "{}\nset vbat_warning_cell_voltage = 330\n",
                VALID_5INCH_6S_DIFF_ALL.replace(
                    "set vbat_min_cell_voltage = 350",
                    "set vbat_min_cell_voltage = 300",
                )
            ),
        ),
        (
            "warning == min (350)",
            format!("{VALID_5INCH_6S_DIFF_ALL}\nset vbat_warning_cell_voltage = 350\n"),
        ),
    ] {
        let (code, stdout, stderr) = run_audit_flight_cli(&ok_diff, VALID_ELRS_PROFILE_JSON);
        assert_eq!(
            code, 0,
            "borda válida {label} deve aprovar; stderr={stderr}"
        );
        let ok_report: arkhe_fpv_gate::FlightConfigAuditResult =
            serde_json::from_str(&stdout).expect("JSON válido");
        assert!(ok_report.passed);
    }
}
