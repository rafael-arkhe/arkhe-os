"""Suíte consumidora/integração fail-closed para as 8 etapas e 6 travas FPV."""

from __future__ import annotations

import copy
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

LABS_ROOT = Path(__file__).resolve().parents[1]
VALIDATOR_CLI = LABS_ROOT / "validator.py"
if str(LABS_ROOT) not in sys.path:
    sys.path.insert(0, str(LABS_ROOT))

from contracts import (  # noqa: E402
    ContinuityStatus,
    DroneClass,
    FlightMode,
    FpvSafetyError,
    FrameGeometry,
    MaterialType,
    PipelineStage,
    SafetyLockId,
    VideoEcosystem,
)
from validator import (  # noqa: E402
    enforce_manifest,
    evaluate_with_arkhe_fpv_gate,
    find_arkhe_fpv_gate_binary,
    is_rust_parity_required,
    parse_manifest,
    parse_manifest_json,
    validate_manifest,
)

DIFFERENTIAL_VECTORS_PATH = LABS_ROOT / "fpv_differential_vectors.json"


def _make_5in_6s_freestyle_manifest() -> dict[str, Any]:
    return {
        "build_name": "freestyle-5in-6s-dji-o4",
        "bom": {
            "drone_class": DroneClass.FREESTYLE_5_INCH.value,
            "frame_size_inches": 5.0,
            "frame_geometry": FrameGeometry.SQUISHED_X.value,
            "frame_material": MaterialType.CARBON_FIBER.value,
            "mount_material": MaterialType.TPU.value,
            "motor_count": 4,
            "cw_prop_count": 2,
            "ccw_prop_count": 2,
            "has_esc_4in1": True,
            "has_flight_controller": True,
            "has_camera": True,
            "has_vtx": True,
            "has_elrs_receiver": True,
            "has_lipo_battery": True,
            "camera_ecosystem": VideoEcosystem.DJI_O4.value,
            "vtx_ecosystem": VideoEcosystem.DJI_O4.value,
            "goggles_ecosystem": VideoEcosystem.DJI_O4.value,
            "mechanical_assembly_done": True,
        },
        "powertrain": {
            "motor_kv": 1950,
            "lipo_cells": 6,
            "all_up_weight_grams": 680,
            "max_thrust_per_motor_grams": 1150,
        },
        "bench": {
            "continuity_status": ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY.value,
            "low_esr_capacitor_voltage": 35,
            "smoke_stopper_used": True,
            "smoke_stopper_tripped": False,
            "soldering_done": True,
            "props_installed": False,
            "props_installed_only_at_field": True,
            "vtx_antenna_connected": True,
            "vtx_powered": True,
        },
        "firmware": {
            "rx_protocol": "CRSF",
            "arm_channel": "AUX1",
            "esc_protocol": "DShot600",
            "failsafe_tested_props_off": True,
            "failsafe_motors_stopped": True,
            "diff_all_backup_saved": True,
        },
        "radio": {
            "channel_order": "AETR",
            "elrs_tx_version": "3.5.1",
            "elrs_rx_version": "3.5.0",
        },
        "lipo_preflight": {
            "min_cell_voltage_mv": 3200,
            "landing_cell_voltage_mv": 3500,
            "storage_cell_voltage_mv": 3800,
            "max_cell_delta_mv": 20,
            "balanced_charge_in_lipo_bag": True,
            "no_swelling_or_damage": True,
            "simulator_hours_completed": 12,
        },
        "flight_ops": {
            "initial_flight_mode": FlightMode.ANGLE.value,
            "fpv_goggles_used": True,
            "visual_observer_present": True,
            "aircraft_registered": True,
            "local_rules_verified": True,
            "post_crash_sequence": ["disarm", "disconnect_lipo", "inspect"],
        },
    }


def _make_3in_4s_sub250_manifest() -> dict[str, Any]:
    return {
        "build_name": "micro-3in-4s-sub250-walksnail",
        "bom": {
            "drone_class": DroneClass.MICRO_3_INCH.value,
            "frame_size_inches": 3.0,
            "frame_geometry": FrameGeometry.TRUE_X.value,
            "frame_material": MaterialType.CARBON_FIBER.value,
            "mount_material": MaterialType.TPU.value,
            "motor_count": 4,
            "cw_prop_count": 2,
            "ccw_prop_count": 2,
            "has_esc_4in1": True,
            "has_flight_controller": True,
            "has_camera": True,
            "has_vtx": True,
            "has_elrs_receiver": True,
            "has_lipo_battery": True,
            "camera_ecosystem": VideoEcosystem.WALKSNAIL.value,
            "vtx_ecosystem": VideoEcosystem.WALKSNAIL.value,
            "goggles_ecosystem": VideoEcosystem.WALKSNAIL.value,
            "mechanical_assembly_done": True,
        },
        "powertrain": {
            "motor_kv": 3800,
            "lipo_cells": 4,
            "all_up_weight_grams": 235,
            "max_thrust_per_motor_grams": 320,
        },
        "bench": {
            "continuity_status": ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY.value,
            "low_esr_capacitor_voltage": 25,
            "smoke_stopper_used": True,
            "smoke_stopper_tripped": False,
            "soldering_done": True,
            "props_installed": False,
            "props_installed_only_at_field": True,
            "vtx_antenna_connected": True,
            "vtx_powered": True,
        },
        "firmware": {
            "rx_protocol": "CRSF",
            "arm_channel": "AUX1",
            "esc_protocol": "DShot600",
            "failsafe_tested_props_off": True,
            "failsafe_motors_stopped": True,
            "diff_all_backup_saved": True,
        },
        "radio": {
            "channel_order": "AETR",
            "elrs_tx_version": "3.4.3",
            "elrs_rx_version": "3.5.0",
        },
        "lipo_preflight": {
            "min_cell_voltage_mv": 3100,
            "landing_cell_voltage_mv": 3500,
            "storage_cell_voltage_mv": 3820,
            "max_cell_delta_mv": 25,
            "balanced_charge_in_lipo_bag": True,
            "no_swelling_or_damage": True,
            "simulator_hours_completed": 6,
        },
        "flight_ops": {
            "initial_flight_mode": FlightMode.ANGLE.value,
            "fpv_goggles_used": False,
            "visual_observer_present": False,
            "aircraft_registered": False,
            "local_rules_verified": True,
            "post_crash_sequence": ["disarm", "disconnect_lipo", "inspect"],
        },
    }


def _make_7in_6s_lr_manifest() -> dict[str, Any]:
    return {
        "build_name": "long-range-7in-6s-analog",
        "bom": {
            "drone_class": DroneClass.LONG_RANGE_7_INCH.value,
            "frame_size_inches": 7.0,
            "frame_geometry": FrameGeometry.DEADCAT.value,
            "frame_material": MaterialType.CARBON_FIBER.value,
            "mount_material": MaterialType.TPU.value,
            "motor_count": 4,
            "cw_prop_count": 2,
            "ccw_prop_count": 2,
            "has_esc_4in1": True,
            "has_flight_controller": True,
            "has_camera": True,
            "has_vtx": True,
            "has_elrs_receiver": True,
            "has_lipo_battery": True,
            "camera_ecosystem": VideoEcosystem.ANALOG.value,
            "vtx_ecosystem": VideoEcosystem.ANALOG.value,
            "goggles_ecosystem": VideoEcosystem.ANALOG.value,
            "mechanical_assembly_done": True,
        },
        "powertrain": {
            "motor_kv": 1300,
            "lipo_cells": 6,
            "all_up_weight_grams": 1150,
            "max_thrust_per_motor_grams": 1400,
        },
        "bench": {
            "continuity_status": ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY.value,
            "low_esr_capacitor_voltage": 50,
            "smoke_stopper_used": True,
            "smoke_stopper_tripped": False,
            "soldering_done": True,
            "props_installed": False,
            "props_installed_only_at_field": True,
            "vtx_antenna_connected": True,
            "vtx_powered": True,
        },
        "firmware": {
            "rx_protocol": "CRSF",
            "arm_channel": "AUX1",
            "esc_protocol": "DShot600",
            "failsafe_tested_props_off": True,
            "failsafe_motors_stopped": True,
            "diff_all_backup_saved": True,
        },
        "radio": {
            "channel_order": "AETR",
            "elrs_tx_version": "3.5.0",
            "elrs_rx_version": "3.3.2",
        },
        "lipo_preflight": {
            "min_cell_voltage_mv": 3050,
            "landing_cell_voltage_mv": 3450,
            "storage_cell_voltage_mv": 3780,
            "max_cell_delta_mv": 30,
            "balanced_charge_in_lipo_bag": True,
            "no_swelling_or_damage": True,
            "simulator_hours_completed": 20,
        },
        "flight_ops": {
            "initial_flight_mode": FlightMode.ANGLE.value,
            "fpv_goggles_used": True,
            "visual_observer_present": True,
            "aircraft_registered": True,
            "local_rules_verified": True,
            "post_crash_sequence": ["disarm", "disconnect_lipo", "inspect"],
        },
    }


def _run_cli(
    tmp_path: Path, payload: dict[str, Any], filename: str = "manifest.json"
) -> tuple[int, dict[str, Any] | None, str]:
    manifest_file = tmp_path / filename
    manifest_file.write_text(json.dumps(payload), encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(VALIDATOR_CLI), str(manifest_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    parsed = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc.returncode, parsed, proc.stderr


@pytest.mark.parametrize(
    ("builder", "expected_min_twr_milli"),
    [
        (_make_5in_6s_freestyle_manifest, 5000),
        (_make_3in_4s_sub250_manifest, 2000),
        (_make_7in_6s_lr_manifest, 2000),
    ],
)
def test_cli_approves_valid_fpv_manifests(
    tmp_path: Path,
    builder: Any,
    expected_min_twr_milli: int,
) -> None:
    rc, report, stderr = _run_cli(tmp_path, builder())
    assert rc == 0, f"CLI falhou inesperadamente: stderr={stderr}, report={report}"
    assert report is not None
    assert report["passed"] is True
    assert report["violations"] == []
    assert len(report["stages"]) == 8
    assert all(stage["passed"] for stage in report["stages"])
    assert report["twr_milli"] >= expected_min_twr_milli


def test_cli_approves_5in_racing_build_with_10_to_1_twr(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["build_name"] = "racing-5in-6s-hdzero"
    payload["bom"]["drone_class"] = DroneClass.RACING_5_INCH.value
    payload["bom"]["frame_geometry"] = FrameGeometry.TRUE_X.value
    payload["bom"]["camera_ecosystem"] = VideoEcosystem.HDZERO.value
    payload["bom"]["vtx_ecosystem"] = VideoEcosystem.HDZERO.value
    payload["bom"]["goggles_ecosystem"] = VideoEcosystem.HDZERO.value
    payload["powertrain"]["all_up_weight_grams"] = 520
    payload["powertrain"]["max_thrust_per_motor_grams"] = 1400

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 0
    assert report is not None
    assert report["passed"] is True
    assert report["twr_milli"] >= 10000


def test_stage_1_rejects_incomplete_bom_and_unbalanced_props(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["bom"]["cw_prop_count"] = 3
    payload["bom"]["ccw_prop_count"] = 1
    payload["bom"]["has_elrs_receiver"] = False

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    codes = {v["code"] for v in report["violations"]}
    assert "BOM_PROP_BALANCE_INVALID" in codes
    assert "BOM_MISSING_ELRS_RX" in codes


def test_stage_2_rejects_5in_pla_frame(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["bom"]["frame_material"] = MaterialType.PLA.value

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(
        v["stage"] == PipelineStage.STAGE_2_FRAME_AND_VIDEO.value
        and v["code"] == "FRAME_STRUCTURAL_MATERIAL_FORBIDDEN"
        for v in report["violations"]
    )


def test_stage_2_rejects_dji_o4_mixed_with_analog_goggles(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["bom"]["goggles_ecosystem"] = VideoEcosystem.ANALOG.value

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(
        v["stage"] == PipelineStage.STAGE_2_FRAME_AND_VIDEO.value
        and v["code"] == "VIDEO_ECOSYSTEM_MISMATCH"
        for v in report["violations"]
    )


def test_stage_3_rejects_out_of_range_kv_for_6s(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["powertrain"]["motor_kv"] = 2600  # KV de 4S em bateria 6S

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(
        v["stage"] == PipelineStage.STAGE_3_POWERTRAIN_AND_THRUST.value
        and v["code"] == "KV_LIPO_OUT_OF_RANGE"
        for v in report["violations"]
    )


def test_stage_3_rejects_thrust_to_weight_below_2_to_1(tmp_path: Path) -> None:
    payload = _make_7in_6s_lr_manifest()
    payload["powertrain"]["all_up_weight_grams"] = 2000
    payload["powertrain"]["max_thrust_per_motor_grams"] = 900  # 1.8:1

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(v["code"] == "THRUST_TO_WEIGHT_BELOW_MINIMUM" for v in report["violations"])


def test_stage_3_rejects_racing_below_10_to_1(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["bom"]["drone_class"] = DroneClass.RACING_5_INCH.value
    payload["powertrain"]["all_up_weight_grams"] = 680
    payload["powertrain"]["max_thrust_per_motor_grams"] = 1150  # 6.76:1 (< 10:1)

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(v["code"] == "THRUST_TO_WEIGHT_BELOW_RACING" for v in report["violations"])


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_code", "expected_lock"),
    [
        (
            "smoke_stopper_used",
            False,
            "SMOKE_STOPPER_REQUIRED",
            SafetyLockId.SMOKE_STOPPER_FIRST_POWER.value,
        ),
        (
            "props_installed",
            True,
            "PROPS_INSTALLED_ON_BENCH",
            SafetyLockId.PROPS_OFF_BENCH.value,
        ),
        (
            "vtx_antenna_connected",
            False,
            "VTX_ANTENNA_MISSING",
            SafetyLockId.VTX_ANTENNA_ATTACHED.value,
        ),
        (
            "continuity_status",
            ContinuityStatus.CONTINUOUS_SHORT.value,
            "BENCH_CONTINUITY_FAILED",
            SafetyLockId.SMOKE_STOPPER_FIRST_POWER.value,
        ),
        (
            "low_esr_capacitor_voltage",
            25,
            "LOW_ESR_CAPACITOR_UNDERRATED",
            None,
        ),
    ],
)
def test_stage_4_bench_safety_locks_fail_closed(
    tmp_path: Path,
    field_name: str,
    bad_value: Any,
    expected_code: str,
    expected_lock: str | None,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["bench"][field_name] = bad_value

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(
        v["stage"] == PipelineStage.STAGE_4_BENCH_SAFETY.value
        and v["code"] == expected_code
        and v["lock_id"] == expected_lock
        for v in report["violations"]
    )


def test_stage_5_rejects_unverified_failsafe_and_missing_diff_all(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["firmware"]["failsafe_tested_props_off"] = False
    payload["firmware"]["diff_all_backup_saved"] = False

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    codes = {v["code"] for v in report["violations"]}
    assert "FAILSAFE_NOT_VERIFIED" in codes
    assert "DIFF_ALL_BACKUP_MISSING" in codes


def test_stage_6_rejects_elrs_major_mismatch_and_wrong_channel_order(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["radio"]["channel_order"] = "TAER"
    payload["radio"]["elrs_tx_version"] = "3.5.1"
    payload["radio"]["elrs_rx_version"] = "2.5.2"

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    codes = {v["code"] for v in report["violations"]}
    assert "RADIO_CHANNEL_ORDER_INVALID" in codes
    assert "ELRS_MAJOR_MISMATCH" in codes


@pytest.mark.parametrize(
    ("field_name", "bad_value", "expected_code"),
    [
        ("min_cell_voltage_mv", 2950, "LIPO_BELOW_ABSOLUTE_MIN"),
        ("min_cell_voltage_mv", 4250, "LIPO_ABOVE_ABSOLUTE_MAX"),
        ("storage_cell_voltage_mv", 3600, "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE"),
        ("storage_cell_voltage_mv", 4100, "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE"),
        ("balanced_charge_in_lipo_bag", False, "LIPO_BALANCED_CHARGE_BAG_REQUIRED"),
        ("simulator_hours_completed", 0, "SIMULATOR_PREFLIGHT_REQUIRED"),
    ],
)
def test_stage_7_lipo_and_preflight_limits(
    tmp_path: Path,
    field_name: str,
    bad_value: Any,
    expected_code: str,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["lipo_preflight"][field_name] = bad_value

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    assert any(
        v["stage"] == PipelineStage.STAGE_7_LIPO_AND_PREFLIGHT.value and v["code"] == expected_code
        for v in report["violations"]
    )


def test_stage_8_rejects_acro_initial_mode_missing_spotter_and_bad_post_crash(
    tmp_path: Path,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["flight_ops"]["initial_flight_mode"] = FlightMode.ACRO.value
    payload["flight_ops"]["visual_observer_present"] = False
    payload["flight_ops"]["aircraft_registered"] = False
    payload["flight_ops"]["post_crash_sequence"] = ["inspect", "disarm", "disconnect_lipo"]

    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == 1
    assert report is not None
    codes = {v["code"] for v in report["violations"]}
    assert "INITIAL_FLIGHT_MODE_NOT_ANGLE" in codes
    assert "VISUAL_OBSERVER_REQUIRED_FOR_FPV_GOGGLES" in codes
    assert "AIRCRAFT_REGISTRATION_REQUIRED_OVER_250G" in codes
    assert "POST_CRASH_SEQUENCE_INVALID" in codes


def test_cli_fails_closed_on_unknown_field_and_enforce_raises_safety_error(
    tmp_path: Path,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["unexpected_extra_field"] = True

    rc, report, stderr = _run_cli(tmp_path, payload)
    assert rc == 2
    assert report is None
    assert "campos desconhecidos" in stderr

    unsafe = copy.deepcopy(_make_5in_6s_freestyle_manifest())
    unsafe["bench"]["props_installed"] = True
    manifest = parse_manifest(unsafe)
    with pytest.raises(FpvSafetyError) as exc_info:
        enforce_manifest(manifest)
    assert exc_info.value.lock_id == SafetyLockId.PROPS_OFF_BENCH


def _make_tiny_whoop_1s_manifest() -> dict[str, Any]:
    payload = _make_3in_4s_sub250_manifest()
    payload["build_name"] = "tiny-whoop-1s-analog"
    payload["bom"]["drone_class"] = DroneClass.TINY_WHOOP.value
    payload["bom"]["frame_size_inches"] = 1.6
    payload["bom"]["frame_geometry"] = FrameGeometry.WHOOP_DUCTED.value
    payload["bom"]["frame_material"] = MaterialType.POLYCARBONATE.value
    payload["bom"]["mount_material"] = MaterialType.POLYCARBONATE.value
    payload["bom"]["camera_ecosystem"] = VideoEcosystem.ANALOG.value
    payload["bom"]["vtx_ecosystem"] = VideoEcosystem.ANALOG.value
    payload["bom"]["goggles_ecosystem"] = VideoEcosystem.ANALOG.value
    payload["powertrain"]["motor_kv"] = 20000
    payload["powertrain"]["lipo_cells"] = 1
    payload["powertrain"]["all_up_weight_grams"] = 32
    payload["powertrain"]["max_thrust_per_motor_grams"] = 25  # 3.125:1
    payload["bench"]["low_esr_capacitor_voltage"] = 16
    return payload


def _run_cli_raw(
    tmp_path: Path, raw_json: str, filename: str = "raw_manifest.json"
) -> tuple[int, dict[str, Any] | None, str]:
    manifest_file = tmp_path / filename
    manifest_file.write_text(raw_json, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(VALIDATOR_CLI), str(manifest_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    parsed = json.loads(proc.stdout) if proc.stdout.strip() else None
    return proc.returncode, parsed, proc.stderr


def test_python_rejects_duplicate_keys_swollen_lipo_and_sub250g_goggles_without_spotter(
    tmp_path: Path,
) -> None:
    # 1. Chave JSON duplicada rejeitada via object_pairs_hook (paridade F0.1)
    raw = json.dumps(_make_5in_6s_freestyle_manifest())
    dup_raw = raw.replace('"motor_kv": 1950', '"motor_kv": 1950, "motor_kv": 1950', 1)
    with pytest.raises(FpvSafetyError, match="duplicada"):
        parse_manifest_json(dup_raw)

    dup_file = tmp_path / "dup.json"
    dup_file.write_text(dup_raw, encoding="utf-8")
    proc = subprocess.run(
        [sys.executable, str(VALIDATOR_CLI), str(dup_file)],
        capture_output=True,
        text=True,
        check=False,
    )
    assert proc.returncode == 2
    assert "duplicada" in proc.stderr

    # 2. Bateria inchada/danificada (no_swelling_or_damage=false) rejeitada na Trava 5
    damaged = _make_5in_6s_freestyle_manifest()
    damaged["lipo_preflight"]["no_swelling_or_damage"] = False
    rc, report, _ = _run_cli(tmp_path, damaged, "damaged.json")
    assert rc == 1
    assert report is not None
    assert any(
        v["code"] == "LIPO_DAMAGED_OR_SWOLLEN"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )

    # 3. Sub-250g com óculos FPV sem observador visual rejeitado na Trava 6
    sub250_goggles = _make_3in_4s_sub250_manifest()
    sub250_goggles["flight_ops"]["fpv_goggles_used"] = True
    sub250_goggles["flight_ops"]["visual_observer_present"] = False
    rc, report, _ = _run_cli(tmp_path, sub250_goggles, "sub250_goggles.json")
    assert rc == 1
    assert report is not None
    assert any(
        v["code"] == "VISUAL_OBSERVER_REQUIRED_FOR_FPV_GOGGLES"
        and v["lock_id"] == SafetyLockId.REGULATORY_AND_SPOTTER.value
        for v in report["violations"]
    )


@pytest.mark.parametrize(
    ("motor_kv", "expected_rc"),
    [
        (1100, 0),
        (1500, 0),
        (1099, 1),
        (1501, 1),
    ],
)
def test_parity_7in_6s_kv_boundaries(
    tmp_path: Path,
    motor_kv: int,
    expected_rc: int,
) -> None:
    payload = _make_7in_6s_lr_manifest()
    payload["powertrain"]["motor_kv"] = motor_kv
    rc, report, _ = _run_cli(tmp_path, payload)
    assert rc == expected_rc
    assert report is not None
    if expected_rc == 0:
        assert report["passed"] is True
    else:
        assert any(v["code"] == "KV_LIPO_OUT_OF_RANGE" for v in report["violations"])


def test_parity_f01_rejects_duplicate_json_keys_root_and_nested(tmp_path: Path) -> None:
    base = json.dumps(_make_5in_6s_freestyle_manifest())

    dup_root = base.replace(
        '"build_name": "freestyle-5in-6s-dji-o4"',
        '"build_name": "freestyle-5in-6s-dji-o4", "build_name": "duplicate"',
        1,
    )
    rc, report, stderr = _run_cli_raw(tmp_path, dup_root, "dup_root.json")
    assert rc == 2
    assert report is None
    assert "chave JSON duplicada" in stderr

    dup_nested = base.replace(
        '"motor_kv": 1950',
        '"motor_kv": 1950, "motor_kv": 1950',
        1,
    )
    rc, report, stderr = _run_cli_raw(tmp_path, dup_nested, "dup_nested.json")
    assert rc == 2
    assert report is None
    assert "chave JSON duplicada" in stderr


def test_parity_lipo_max_cell_delta_and_swelling_integrity(tmp_path: Path) -> None:
    # Limite exato de 100 mV deve aprovar
    at_limit = _make_5in_6s_freestyle_manifest()
    at_limit["lipo_preflight"]["max_cell_delta_mv"] = 100
    rc, report, _ = _run_cli(tmp_path, at_limit, "delta_100.json")
    assert rc == 0
    assert report is not None and report["passed"] is True

    # 101 mV deve rejeitar na Trava 5
    over_limit = _make_5in_6s_freestyle_manifest()
    over_limit["lipo_preflight"]["max_cell_delta_mv"] = 101
    rc, report, _ = _run_cli(tmp_path, over_limit, "delta_101.json")
    assert rc == 1
    assert report is not None
    assert any(
        v["code"] == "LIPO_CELL_IMBALANCE_TOO_HIGH"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )

    # Bateria inchada ou danificada deve rejeitar na Trava 5
    damaged = _make_5in_6s_freestyle_manifest()
    damaged["lipo_preflight"]["no_swelling_or_damage"] = False
    rc, report, _ = _run_cli(tmp_path, damaged, "damaged.json")
    assert rc == 1
    assert report is not None
    assert any(
        v["code"] == "LIPO_DAMAGED_OR_SWOLLEN"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )


def test_parity_sub250g_fpv_goggles_requires_visual_observer(tmp_path: Path) -> None:
    # Sub-250g com óculos FPV e sem observador visual -> REJEITADO (Trava 6)
    no_spotter = _make_3in_4s_sub250_manifest()
    no_spotter["powertrain"]["all_up_weight_grams"] = 249
    no_spotter["flight_ops"]["fpv_goggles_used"] = True
    no_spotter["flight_ops"]["visual_observer_present"] = False
    rc, report, _ = _run_cli(tmp_path, no_spotter, "sub250_goggles_no_spotter.json")
    assert rc == 1
    assert report is not None
    assert any(
        v["code"] == "VISUAL_OBSERVER_REQUIRED_FOR_FPV_GOGGLES"
        and v["lock_id"] == SafetyLockId.REGULATORY_AND_SPOTTER.value
        for v in report["violations"]
    )

    # Sub-250g com óculos FPV e com observador visual -> APROVADO (sem exigir registro)
    with_spotter = _make_3in_4s_sub250_manifest()
    with_spotter["powertrain"]["all_up_weight_grams"] = 249
    with_spotter["flight_ops"]["fpv_goggles_used"] = True
    with_spotter["flight_ops"]["visual_observer_present"] = True
    with_spotter["flight_ops"]["aircraft_registered"] = False
    rc, report, _ = _run_cli(tmp_path, with_spotter, "sub250_goggles_with_spotter.json")
    assert rc == 0
    assert report is not None and report["passed"] is True


def test_parity_tiny_whoop_micro_3in_and_racing_5in_boundaries(tmp_path: Path) -> None:
    # Tiny whoop 1S válido (20000 KV) e inválido (9999 KV)
    whoop_ok = _make_tiny_whoop_1s_manifest()
    rc, report, _ = _run_cli(tmp_path, whoop_ok, "whoop_ok.json")
    assert rc == 0 and report is not None and report["passed"] is True

    whoop_bad_kv = _make_tiny_whoop_1s_manifest()
    whoop_bad_kv["powertrain"]["motor_kv"] = 9999
    rc, report, _ = _run_cli(tmp_path, whoop_bad_kv, "whoop_bad_kv.json")
    assert rc == 1 and report is not None
    assert any(v["code"] == "KV_LIPO_OUT_OF_RANGE" for v in report["violations"])

    # Micro 3" 4S fora de faixa (4501 KV > 4500 KV)
    micro_bad_kv = _make_3in_4s_sub250_manifest()
    micro_bad_kv["powertrain"]["motor_kv"] = 4501
    rc, report, _ = _run_cli(tmp_path, micro_bad_kv, "micro_bad_kv.json")
    assert rc == 1 and report is not None
    assert any(v["code"] == "KV_LIPO_OUT_OF_RANGE" for v in report["violations"])

    # Racing 5" exatamente 10.0:1 aprova; 9.99:1 rejeita
    racing_exact = _make_5in_6s_freestyle_manifest()
    racing_exact["bom"]["drone_class"] = DroneClass.RACING_5_INCH.value
    racing_exact["powertrain"]["all_up_weight_grams"] = 500
    racing_exact["powertrain"]["max_thrust_per_motor_grams"] = 1250  # 10.0:1
    rc, report, _ = _run_cli(tmp_path, racing_exact, "racing_exact.json")
    assert rc == 0 and report is not None and report["passed"] is True

    racing_low = _make_5in_6s_freestyle_manifest()
    racing_low["bom"]["drone_class"] = DroneClass.RACING_5_INCH.value
    racing_low["powertrain"]["all_up_weight_grams"] = 500
    racing_low["powertrain"]["max_thrust_per_motor_grams"] = 1248  # 9.984:1
    rc, report, _ = _run_cli(tmp_path, racing_low, "racing_low.json")
    assert rc == 1 and report is not None
    assert any(v["code"] == "THRUST_TO_WEIGHT_BELOW_RACING" for v in report["violations"])


def _deep_merge(base: dict[str, Any], patch: dict[str, Any]) -> dict[str, Any]:
    merged = copy.deepcopy(base)
    for key, value in patch.items():
        if isinstance(value, dict) and isinstance(merged.get(key), dict):
            merged[key] = _deep_merge(merged[key], value)
        else:
            merged[key] = copy.deepcopy(value)
    return merged


def _remove_path(root: dict[str, Any], path: list[str]) -> None:
    current: dict[str, Any] = root
    for segment in path[:-1]:
        current = current[segment]
    del current[path[-1]]


def test_shared_differential_vectors_parity_with_arkhe_fpv_gate(tmp_path: Path) -> None:
    suite = json.loads(DIFFERENTIAL_VECTORS_PATH.read_text(encoding="utf-8"))
    base_py = suite["base_python_manifest"]
    rust_bin = find_arkhe_fpv_gate_binary()
    if rust_bin is None:
        if is_rust_parity_required():
            pytest.fail(
                "FAIL_CLOSED: binário canônico `arkhe-fpv-gate` ausente com "
                "CI=true ou ARKHE_FPV_REQUIRE_RUST_PARITY=1; compile com "
                "`cargo build -p arkhe-fpv-gate --bin arkhe-fpv-gate` ou configure "
                "ARKHE_FPV_GATE_BIN."
            )
        pytest.skip(
            "binário local `arkhe-fpv-gate` não compilado fora de CI; "
            "execute `cargo build -p arkhe-fpv-gate --bin arkhe-fpv-gate` ou defina "
            "ARKHE_FPV_REQUIRE_RUST_PARITY=1 para exigir paridade fail-closed."
        )

    for vector in suite["vectors"]:
        vid = vector["id"]
        expected = vector["expected"]

        if expected == "parse_error":
            if "duplicate_key_needle" in vector:
                raw_py = json.dumps(base_py).replace(
                    vector["duplicate_key_needle"],
                    vector["duplicate_key_replacement"],
                    1,
                )
            else:
                py_payload = _deep_merge(base_py, vector.get("python_patch", {}))
                for path in vector.get("python_remove_paths", []):
                    _remove_path(py_payload, path)
                raw_py = json.dumps(py_payload, ensure_ascii=False)
            with pytest.raises(FpvSafetyError):
                parse_manifest_json(raw_py)
            rc, report, _ = _run_cli_raw(tmp_path, raw_py, f"{vid}.json")
            assert rc == 2, f"vetor `{vid}` deveria retornar parse_error (exit 2), obtido {rc}"
            assert report is None
            continue

        py_payload = _deep_merge(base_py, vector.get("python_patch", {}))
        rc, report, stderr = _run_cli(tmp_path, py_payload, f"{vid}.json")
        if expected == "approved":
            assert rc == 0, f"vetor `{vid}` deveria aprovar em Python: stderr={stderr}"
            assert report is not None and report["passed"] is True
        else:
            assert rc == 1, f"vetor `{vid}` deveria rejeitar em Python: report={report}"
            assert report is not None and report["passed"] is False

        manifest = parse_manifest(py_payload)
        rust_rc, rust_verdict = evaluate_with_arkhe_fpv_gate(manifest, binary=rust_bin)
        expected_rust_rc = 0 if expected == "approved" else 2
        assert rust_rc == expected_rust_rc, (
            f"split-brain detectado no vetor `{vid}`: "
            f"Python rc={rc}, Rust rc={rust_rc}, verdict={rust_verdict}"
        )
        assert rust_verdict["decision"] == expected


def test_differential_parity_fails_closed_when_binary_missing_in_ci(
    monkeypatch: pytest.MonkeyPatch,
    tmp_path: Path,
) -> None:
    missing_bin = tmp_path / "missing-arkhe-fpv-gate"

    # 1. Em CI (CI=true), binário ausente deve falhar fail-closed (nunca passar silenciosamente).
    monkeypatch.setenv("CI", "true")
    monkeypatch.delenv("ARKHE_FPV_REQUIRE_RUST_PARITY", raising=False)
    monkeypatch.setenv("ARKHE_FPV_GATE_BIN", str(missing_bin))
    with pytest.raises(pytest.fail.Exception, match="FAIL_CLOSED"):
        test_shared_differential_vectors_parity_with_arkhe_fpv_gate(tmp_path)

    # 2. Com ARKHE_FPV_REQUIRE_RUST_PARITY=1 fora de CI, binário ausente também deve falhar.
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.setenv("ARKHE_FPV_REQUIRE_RUST_PARITY", "1")
    monkeypatch.setenv("ARKHE_FPV_GATE_BIN", str(missing_bin))
    with pytest.raises(pytest.fail.Exception, match="FAIL_CLOSED"):
        test_shared_differential_vectors_parity_with_arkhe_fpv_gate(tmp_path)

    # 3. Em ambiente local sem CI nem ARKHE_FPV_REQUIRE_RUST_PARITY, deve usar skip explícito.
    monkeypatch.delenv("CI", raising=False)
    monkeypatch.delenv("ARKHE_FPV_REQUIRE_RUST_PARITY", raising=False)
    monkeypatch.setenv("ARKHE_FPV_GATE_BIN", str(missing_bin))
    with pytest.raises(pytest.skip.Exception):
        test_shared_differential_vectors_parity_with_arkhe_fpv_gate(tmp_path)

    # 4. Em CI com binário corrompido/não executável, deve falhar imediatamente (fail-closed)
    # tanto na delegação Python (`validate_manifest` / CLI) quanto em `evaluate_with_arkhe_fpv_gate`.
    corrupted_bin = tmp_path / "corrupted-arkhe-fpv-gate"
    corrupted_bin.write_bytes(b"not-a-valid-elf-binary")
    corrupted_bin.chmod(0o755)
    monkeypatch.setenv("CI", "true")
    monkeypatch.setenv("ARKHE_FPV_GATE_BIN", str(corrupted_bin))
    manifest = parse_manifest(_make_5in_6s_freestyle_manifest())
    with pytest.raises(FpvSafetyError, match="FAIL_CLOSED"):
        evaluate_with_arkhe_fpv_gate(manifest, binary=corrupted_bin)
    with pytest.raises(FpvSafetyError, match="FAIL_CLOSED"):
        validate_manifest(manifest)
    rc, report, stderr = _run_cli(tmp_path, _make_5in_6s_freestyle_manifest(), "corrupted_bin.json")
    assert rc == 2
    assert report is None
    assert "FAIL_CLOSED" in stderr


@pytest.mark.parametrize(
    ("section", "field_name"),
    [
        ("lipo_preflight", "no_swelling_or_damage"),
        ("lipo_preflight", "max_cell_delta_mv"),
        ("flight_ops", "fpv_goggles_used"),
        ("bom", "mechanical_assembly_done"),
        ("bench", "soldering_done"),
        ("bench", "props_installed_only_at_field"),
        ("bench", "smoke_stopper_tripped"),
        ("flight_ops", "local_rules_verified"),
    ],
)
def test_missing_safety_fields_fail_closed_without_defaults(
    tmp_path: Path,
    section: str,
    field_name: str,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    del payload[section][field_name]
    rc, report, stderr = _run_cli(tmp_path, payload, f"missing_{field_name}.json")
    assert rc == 2
    assert report is None
    assert "campos obrigatórios ausentes" in stderr


def test_nfd_build_name_rejected_fail_closed_via_rust_delegation(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["build_name"] = "arkhe\u0065\u0301-fpv-nfd"
    rc, report, stderr = _run_cli(tmp_path, payload, "nfd_build_name.json")
    assert rc == 2
    assert report is None
    assert "FAIL_CLOSED" in stderr


def test_charged_min_cell_4_16v_with_3_50v_landing_matches_rust_parity(tmp_path: Path) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload["lipo_preflight"]["min_cell_voltage_mv"] = 4160
    payload["lipo_preflight"]["landing_cell_voltage_mv"] = 3500
    rc, report, stderr = _run_cli(tmp_path, payload, "charged_lipo_416.json")
    assert rc == 0, f"Deveria aprovar em paridade com Rust; stderr={stderr}, report={report}"
    assert report is not None and report["passed"] is True


def test_canonical_integer_contract_rejects_boundary_breach(tmp_path: Path) -> None:
    """Contrato inteiro canônico rejeita floats de arredondamento e violações exatas de borda."""
    # 1. Floats de bypass de round() devem ser rejeitados fail-closed no parsing (exit 2).
    float_bypass_cases = [
        ("powertrain", "all_up_weight_grams", 250.49),
        ("powertrain", "max_thrust_per_motor_grams", 1150.5),
        ("lipo_preflight", "min_cell_voltage_mv", 2999.6),
        ("lipo_preflight", "landing_cell_voltage_mv", 3399.6),
        ("lipo_preflight", "storage_cell_voltage_mv", 3749.6),
        ("lipo_preflight", "simulator_hours_completed", 0.6),
    ]
    for section, field_name, float_value in float_bypass_cases:
        payload = _make_5in_6s_freestyle_manifest()
        payload[section][field_name] = float_value
        with pytest.raises(FpvSafetyError, match="esperado inteiro"):
            parse_manifest(payload)
        rc, report, stderr = _run_cli(tmp_path, payload, f"float_{field_name}.json")
        assert rc == 2
        assert report is None
        assert "esperado inteiro" in stderr

    # 2. Violações inteiras exatas na fronteira devem ser rejeitadas (sem arredondamento).
    boundary_breach_cases = [
        (
            "weight_251g_unregistered",
            _make_3in_4s_sub250_manifest(),
            ("powertrain", "all_up_weight_grams", 251),
            "AIRCRAFT_REGISTRATION_REQUIRED_OVER_250G",
        ),
        (
            "min_cell_2999mv",
            _make_5in_6s_freestyle_manifest(),
            ("lipo_preflight", "min_cell_voltage_mv", 2999),
            "LIPO_BELOW_ABSOLUTE_MIN",
        ),
        (
            "landing_cell_3399mv",
            _make_5in_6s_freestyle_manifest(),
            ("lipo_preflight", "landing_cell_voltage_mv", 3399),
            "LIPO_LANDING_VOLTAGE_OUT_OF_RANGE",
        ),
        (
            "storage_cell_3749mv",
            _make_5in_6s_freestyle_manifest(),
            ("lipo_preflight", "storage_cell_voltage_mv", 3749),
            "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE",
        ),
    ]
    for label, payload, (section, field_name, bad_int), expected_code in boundary_breach_cases:
        payload[section][field_name] = bad_int
        rc, report, _ = _run_cli(tmp_path, payload, f"breach_{label}.json")
        assert rc == 1
        assert report is not None and report["passed"] is False
        assert any(v["code"] == expected_code for v in report["violations"])

    # 3. TWR racing 9999 milli (9.999:1) nunca arredonda para 10000 milli (10.0:1).
    racing_sub_10 = _make_5in_6s_freestyle_manifest()
    racing_sub_10["bom"]["drone_class"] = DroneClass.RACING_5_INCH.value
    racing_sub_10["powertrain"]["all_up_weight_grams"] = 10000
    racing_sub_10["powertrain"]["max_thrust_per_motor_grams"] = 24999
    rc, report, _ = _run_cli(tmp_path, racing_sub_10, "racing_twr_9999.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert report["twr_milli"] == 9999
    assert any(v["code"] == "THRUST_TO_WEIGHT_BELOW_RACING" for v in report["violations"])


@pytest.mark.parametrize(
    ("section", "field_name", "unsafe_value", "expected_code"),
    [
        ("bom", "mechanical_assembly_done", False, "FPV_STAGE2_MECHANICAL_INCOMPLETE"),
        ("bench", "soldering_done", False, "FPV_STAGE4_SOLDERING_INCOMPLETE"),
        ("bench", "props_installed_only_at_field", False, "FPV_LOCK_L1_PROPS_NOT_LAST"),
        ("bench", "smoke_stopper_tripped", True, "FPV_LOCK_L2_SMOKE_STOPPER_TRIPPED"),
        ("flight_ops", "local_rules_verified", False, "FPV_LOCK_L6_LOCAL_RULES_UNVERIFIED"),
    ],
)
def test_exposed_safety_and_stage_booleans_reject_when_unsafe(
    tmp_path: Path,
    section: str,
    field_name: str,
    unsafe_value: bool,
    expected_code: str,
) -> None:
    payload = _make_5in_6s_freestyle_manifest()
    payload[section][field_name] = unsafe_value
    rc, report, _ = _run_cli(tmp_path, payload, f"unsafe_{field_name}.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    codes = {v["code"] for v in report["violations"]}
    assert expected_code in codes


def test_fail_closed_float_boundary_rounding(tmp_path: Path) -> None:
    """Fronteiras superiores de LiPo em mV e piso de TWR inteiro nunca arredondam para dentro."""
    # 1. Tensão mínima 4201 mV (> 4200 mV) deve falhar na Trava L5.
    high_min_v = _make_5in_6s_freestyle_manifest()
    high_min_v["lipo_preflight"]["min_cell_voltage_mv"] = 4201
    rc, report, _ = _run_cli(tmp_path, high_min_v, "min_v_4201mv.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert any(
        v["code"] == "LIPO_ABOVE_ABSOLUTE_MAX"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )

    # 2. Tensão de pouso 3701 mV (> 3700 mV) deve falhar na Trava L5.
    bad_landing = _make_5in_6s_freestyle_manifest()
    bad_landing["lipo_preflight"]["landing_cell_voltage_mv"] = 3701
    rc, report, _ = _run_cli(tmp_path, bad_landing, "landing_3701mv.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert any(
        v["code"] == "LIPO_LANDING_VOLTAGE_OUT_OF_RANGE"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )

    # 3. Tensão de armazenamento 3851 mV (> 3850 mV) deve falhar na Trava L5.
    bad_storage = _make_5in_6s_freestyle_manifest()
    bad_storage["lipo_preflight"]["storage_cell_voltage_mv"] = 3851
    rc, report, _ = _run_cli(tmp_path, bad_storage, "storage_3851mv.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert any(
        v["code"] == "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE"
        and v["lock_id"] == SafetyLockId.LIPO_SAFETY_ENVELOPE.value
        for v in report["violations"]
    )

    # 4. Horas de simulador 0 deve falhar na Etapa 8.
    zero_sim = _make_5in_6s_freestyle_manifest()
    zero_sim["lipo_preflight"]["simulator_hours_completed"] = 0
    rc, report, _ = _run_cli(tmp_path, zero_sim, "sim_0h.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert any(v["code"] == "SIMULATOR_PREFLIGHT_REQUIRED" for v in report["violations"])

    # 5. TWR 1999m (4 * 4999 / 10000 = 1.9996:1 < 2.0:1) nunca arredonda para 2000m.
    low_twr = _make_7in_6s_lr_manifest()
    low_twr["powertrain"]["all_up_weight_grams"] = 10000
    low_twr["powertrain"]["max_thrust_per_motor_grams"] = 4999
    rc, report, _ = _run_cli(tmp_path, low_twr, "twr_1999m.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert report["twr_milli"] == 1999
    assert any(v["code"] == "THRUST_TO_WEIGHT_BELOW_MINIMUM" for v in report["violations"])


def test_tiny_whoop_rejects_5inch_frame(tmp_path: Path) -> None:
    """Classe tiny_whoop deve rejeitar frame_size_inches incoerente (ex.: 5.0 polegadas)."""
    payload = _make_tiny_whoop_1s_manifest()
    payload["bom"]["frame_size_inches"] = 5.0
    rc, report, _ = _run_cli(tmp_path, payload, "tiny_whoop_5in.json")
    assert rc == 1
    assert report is not None and report["passed"] is False
    assert any(
        v["stage"] == PipelineStage.STAGE_2_FRAME_AND_VIDEO.value
        and v["code"] == "FRAME_SIZE_CLASS_MISMATCH"
        for v in report["violations"]
    )
