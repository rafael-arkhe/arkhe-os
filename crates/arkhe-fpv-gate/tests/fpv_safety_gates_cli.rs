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
    let cases: [(&str, Mutator); 5] = [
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
}
