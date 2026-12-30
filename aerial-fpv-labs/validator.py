#!/usr/bin/env python3
"""Validador determinístico fail-closed das 8 etapas e 6 travas de segurança FPV."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
import shutil
import subprocess
import sys
import tempfile
import unicodedata
from collections.abc import Mapping
from dataclasses import asdict
from enum import Enum
from pathlib import Path
from typing import Any, TypeVar

# Garante que `aerial-fpv-labs/` esteja no sys.path quando executado diretamente via CLI.
_LABS_ROOT = Path(__file__).resolve().parent
if str(_LABS_ROOT) not in sys.path:
    sys.path.insert(0, str(_LABS_ROOT))

from contracts import (  # noqa: E402
    BenchSafetySpec,
    BomSpec,
    ContinuityStatus,
    DroneClass,
    FirmwareSpec,
    FlightAndPostCrashSpec,
    FlightMode,
    FpvBuildManifest,
    FpvSafetyError,
    FrameGeometry,
    LipoAndPreflightSpec,
    MaterialType,
    PipelineStage,
    PowertrainSpec,
    RadioSpec,
    SafetyLockId,
    SafetyViolation,
    StageResult,
    ValidationReport,
    VideoEcosystem,
)

_EnumT = TypeVar("_EnumT", bound=Enum)

_SEMVER_RE = re.compile(r"^(\d+)\.(\d+)(?:\.(\d+))?$")
_CANONICAL_SCHEMA_VERSION = "arkhe.fpv.gate.v1"

_VIDEO_SYSTEM_MAP: dict[VideoEcosystem, str] = {
    VideoEcosystem.ANALOG: "analog",
    VideoEcosystem.DJI_O4: "dji_o4",
    VideoEcosystem.WALKSNAIL: "walksnail",
    VideoEcosystem.HDZERO: "hd_zero",
}

_RUST_STAGE_MAP: dict[str, PipelineStage] = {
    "stage_1_mission_and_bom": PipelineStage.STAGE_1_MISSION_AND_BOM,
    "stage_2_frame_and_video": PipelineStage.STAGE_2_FRAME_AND_VIDEO,
    "stage_3_powertrain_and_thrust": PipelineStage.STAGE_3_POWERTRAIN_AND_THRUST,
    "stage_4_bench_safety": PipelineStage.STAGE_4_BENCH_SAFETY,
    "stage_5_firmware_and_failsafe": PipelineStage.STAGE_5_FIRMWARE_AND_FAILSAFE,
    "stage_6_radio_link": PipelineStage.STAGE_6_RADIO_LINK,
    "stage_7_lipo_safety": PipelineStage.STAGE_7_LIPO_AND_PREFLIGHT,
    "stage_8_preflight_and_post_crash": PipelineStage.STAGE_8_FLIGHT_AND_POST_CRASH,
}

_RUST_LOCK_MAP: dict[str, SafetyLockId] = {
    "l1_props_last": SafetyLockId.PROPS_OFF_BENCH,
    "l2_smoke_stopper_first_power": SafetyLockId.SMOKE_STOPPER_FIRST_POWER,
    "l3_vtx_antenna_attached": SafetyLockId.VTX_ANTENNA_ATTACHED,
    "l4_failsafe_verified": SafetyLockId.FAILSAFE_BENCH_VERIFIED,
    "l5_lipo_safety": SafetyLockId.LIPO_SAFETY_ENVELOPE,
    "l6_regulatory_compliance": SafetyLockId.REGULATORY_AND_SPOTTER,
}

_RUST_VIOLATION_CODE_MAP: dict[str, str] = {
    "FPV_BUILD_ID_EMPTY": "EMPTY_BUILD_NAME",
    "FPV_WEIGHT_OUT_OF_RANGE": "INVALID_MASS_OR_THRUST",
    "FPV_VIDEO_SYSTEM_MISMATCH": "VIDEO_ECOSYSTEM_MISMATCH",
    "FPV_RIGID_PLASTIC_5INCH_FRAME_FORBIDDEN": "FRAME_STRUCTURAL_MATERIAL_FORBIDDEN",
    "FPV_FRAME_STRUCTURAL_MATERIAL_FORBIDDEN": "FRAME_CARBON_REQUIRED",
    "FPV_MOUNTS_MATERIAL_MUST_BE_TPU": "MOUNT_MATERIAL_REQUIRES_TPU",
    "FPV_BATTERY_CELLS_MISMATCH": "UNSUPPORTED_SIZE_CELL_COMBINATION",
    "FPV_MOTOR_KV_OUT_OF_RANGE": "KV_LIPO_OUT_OF_RANGE",
    "FPV_LOCK_L1_PROPS_ON_BENCH": "PROPS_INSTALLED_ON_BENCH",
    "FPV_LOCK_L2_CONTINUITY_NOT_VERIFIED": "BENCH_CONTINUITY_FAILED",
    "FPV_LOCK_L2_CONTINUOUS_SHORT_DETECTED": "BENCH_CONTINUITY_FAILED",
    "FPV_LOCK_L2_SMOKE_STOPPER_MISSING": "SMOKE_STOPPER_REQUIRED",
    "FPV_LOCK_L3_VTX_WITHOUT_ANTENNA": "VTX_ANTENNA_MISSING",
    "FPV_LOCK_L4_AUX1_ARM_MISSING": "FIRMWARE_ARM_CHANNEL_INVALID",
    "FPV_LOCK_L4_TX_POWER_OFF_NOT_TESTED": "FAILSAFE_NOT_VERIFIED",
    "FPV_LOCK_L4_MOTORS_DID_NOT_STOP": "FAILSAFE_NOT_VERIFIED",
    "FPV_STAGE6_RADIO_PROTOCOL_NOT_CRSF": "FIRMWARE_RX_PROTOCOL_INVALID",
    "FPV_STAGE6_CHANNEL_ORDER_NOT_AETR": "RADIO_CHANNEL_ORDER_INVALID",
    "FPV_STAGE6_ELRS_MAJOR_MISMATCH": "ELRS_MAJOR_MISMATCH",
    "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE": "LIPO_BELOW_ABSOLUTE_MIN",
    "FPV_LOCK_L5_LANDING_VOLTAGE_OUT_OF_RANGE": "LIPO_LANDING_VOLTAGE_OUT_OF_RANGE",
    "FPV_LOCK_L5_STORAGE_VOLTAGE_OUT_OF_RANGE": "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE",
    "FPV_LOCK_L5_CELL_IMBALANCE_TOO_HIGH": "LIPO_CELL_IMBALANCE_TOO_HIGH",
    "FPV_LOCK_L5_UNBALANCED_CHARGING": "LIPO_BALANCED_CHARGE_BAG_REQUIRED",
    "FPV_LOCK_L5_NO_FIREPROOF_CONTAINMENT": "LIPO_BALANCED_CHARGE_BAG_REQUIRED",
    "FPV_LOCK_L5_DAMAGED_BATTERY": "LIPO_DAMAGED_OR_SWOLLEN",
    "FPV_STAGE8_SIMULATOR_HOURS_REQUIRED": "SIMULATOR_PREFLIGHT_REQUIRED",
    "FPV_STAGE8_INITIAL_FLIGHT_MODE_NOT_ANGLE": "INITIAL_FLIGHT_MODE_NOT_ANGLE",
    "FPV_LOCK_L6_VISUAL_OBSERVER_REQUIRED": "VISUAL_OBSERVER_REQUIRED_FOR_FPV_GOGGLES",
    "FPV_LOCK_L6_REGISTRATION_REQUIRED": "AIRCRAFT_REGISTRATION_REQUIRED_OVER_250G",
    "FPV_STAGE8_POST_CRASH_SEQUENCE_INVALID": "POST_CRASH_SEQUENCE_INVALID",
}

_ROOT_FIELDS = frozenset(
    {
        "build_name",
        "bom",
        "powertrain",
        "bench",
        "firmware",
        "radio",
        "lipo_preflight",
        "flight_ops",
    }
)
_BOM_FIELDS = frozenset(
    {
        "drone_class",
        "frame_size_inches",
        "frame_geometry",
        "frame_material",
        "mount_material",
        "motor_count",
        "cw_prop_count",
        "ccw_prop_count",
        "has_esc_4in1",
        "has_flight_controller",
        "has_camera",
        "has_vtx",
        "has_elrs_receiver",
        "has_lipo_battery",
        "camera_ecosystem",
        "vtx_ecosystem",
        "goggles_ecosystem",
        "mechanical_assembly_done",
    }
)
_POWERTRAIN_FIELDS = frozenset(
    {
        "motor_kv",
        "lipo_cells",
        "all_up_weight_grams",
        "max_thrust_per_motor_grams",
    }
)
_BENCH_FIELDS = frozenset(
    {
        "continuity_status",
        "low_esr_capacitor_voltage",
        "smoke_stopper_used",
        "smoke_stopper_tripped",
        "soldering_done",
        "props_installed",
        "props_installed_only_at_field",
        "vtx_antenna_connected",
        "vtx_powered",
    }
)
_FIRMWARE_FIELDS = frozenset(
    {
        "rx_protocol",
        "arm_channel",
        "esc_protocol",
        "failsafe_tested_props_off",
        "failsafe_motors_stopped",
        "diff_all_backup_saved",
    }
)
_RADIO_FIELDS = frozenset({"channel_order", "elrs_tx_version", "elrs_rx_version"})
_LIPO_FIELDS = frozenset(
    {
        "min_cell_voltage",
        "landing_cell_voltage",
        "storage_cell_voltage",
        "balanced_charge_in_lipo_bag",
        "simulator_hours_completed",
        "no_swelling_or_damage",
        "max_cell_delta_mv",
    }
)
_FLIGHT_FIELDS = frozenset(
    {
        "initial_flight_mode",
        "visual_observer_present",
        "aircraft_registered",
        "post_crash_sequence",
        "fpv_goggles_used",
        "local_rules_verified",
    }
)


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves JSON duplicadas em qualquer nível de aninhamento (paridade F0.1)."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise FpvSafetyError(
                f"FAIL_CLOSED: chave JSON duplicada rejeitada sob paridade F0.1: {key!r}."
            )
        result[key] = value
    return result


def _require_mapping(
    value: Any,
    required_fields: frozenset[str],
    schema_name: str,
    *,
    optional_fields: frozenset[str] = frozenset(),
) -> Mapping[str, Any]:
    if not isinstance(value, Mapping):
        raise FpvSafetyError(f"{schema_name}: esperado objeto JSON.")
    keys = set(value.keys())
    allowed_fields = required_fields | optional_fields
    unknown = sorted(keys - allowed_fields)
    if unknown:
        raise FpvSafetyError(
            f"{schema_name}: campos desconhecidos rejeitados (fail-closed): {', '.join(unknown)}"
        )
    missing = sorted(required_fields - keys)
    if missing:
        raise FpvSafetyError(f"{schema_name}: campos obrigatórios ausentes: {', '.join(missing)}")
    return value


def _require_str(mapping: Mapping[str, Any], key: str, schema_name: str) -> str:
    value = mapping[key]
    if not isinstance(value, str):
        raise FpvSafetyError(f"{schema_name}.{key}: esperado texto (str).")
    return value


def _require_bool(mapping: Mapping[str, Any], key: str, schema_name: str) -> bool:
    value = mapping[key]
    if not isinstance(value, bool):
        raise FpvSafetyError(f"{schema_name}.{key}: esperado booleano (bool).")
    return value


def _require_int(mapping: Mapping[str, Any], key: str, schema_name: str) -> int:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, int):
        raise FpvSafetyError(f"{schema_name}.{key}: esperado inteiro (int).")
    return value


def _require_float(mapping: Mapping[str, Any], key: str, schema_name: str) -> float:
    value = mapping[key]
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise FpvSafetyError(f"{schema_name}.{key}: esperado número (float).")
    result = float(value)
    if not math.isfinite(result):
        raise FpvSafetyError(f"{schema_name}.{key}: valor numérico não finito rejeitado.")
    return result


def _require_enum(
    mapping: Mapping[str, Any],
    key: str,
    enum_cls: type[_EnumT],
    schema_name: str,
) -> _EnumT:
    raw = _require_str(mapping, key, schema_name)
    try:
        return enum_cls(raw)
    except ValueError as exc:
        valid = ", ".join(member.value for member in enum_cls)
        raise FpvSafetyError(
            f"{schema_name}.{key}: valor inválido {raw!r}; permitidos: {valid}."
        ) from exc


def _require_str_tuple(mapping: Mapping[str, Any], key: str, schema_name: str) -> tuple[str, ...]:
    value = mapping[key]
    if not isinstance(value, list) or not all(isinstance(item, str) for item in value):
        raise FpvSafetyError(f"{schema_name}.{key}: esperada lista de textos (list[str]).")
    return tuple(value)


def _validate_nfc_recursive(value: Any, path: str = "$") -> None:
    """Rejeita strings fora da forma normal Unicode NFC em chaves ou valores (paridade F0.1)."""
    if isinstance(value, str):
        if not unicodedata.is_normalized("NFC", value):
            raise FpvSafetyError(
                f"FAIL_CLOSED: string fora da forma normal Unicode NFC rejeitada em {path}."
            )
    elif isinstance(value, Mapping):
        for key, item in value.items():
            if isinstance(key, str) and not unicodedata.is_normalized("NFC", key):
                raise FpvSafetyError(
                    f"FAIL_CLOSED: chave JSON fora da forma normal Unicode NFC rejeitada em {path}."
                )
            _validate_nfc_recursive(item, f"{path}.{key}")
    elif isinstance(value, list):
        for idx, item in enumerate(value):
            _validate_nfc_recursive(item, f"{path}[{idx}]")


def parse_manifest(payload: Any) -> FpvBuildManifest:
    """Converte e valida estritamente um payload JSON para FpvBuildManifest."""
    root = _require_mapping(payload, _ROOT_FIELDS, "manifest")
    bom_raw = _require_mapping(root["bom"], _BOM_FIELDS, "bom")
    power_raw = _require_mapping(root["powertrain"], _POWERTRAIN_FIELDS, "powertrain")
    bench_raw = _require_mapping(root["bench"], _BENCH_FIELDS, "bench")
    fw_raw = _require_mapping(root["firmware"], _FIRMWARE_FIELDS, "firmware")
    radio_raw = _require_mapping(root["radio"], _RADIO_FIELDS, "radio")
    lipo_raw = _require_mapping(root["lipo_preflight"], _LIPO_FIELDS, "lipo_preflight")
    flight_raw = _require_mapping(root["flight_ops"], _FLIGHT_FIELDS, "flight_ops")

    return FpvBuildManifest(
        build_name=_require_str(root, "build_name", "manifest"),
        bom=BomSpec(
            drone_class=_require_enum(bom_raw, "drone_class", DroneClass, "bom"),
            frame_size_inches=_require_float(bom_raw, "frame_size_inches", "bom"),
            frame_geometry=_require_enum(bom_raw, "frame_geometry", FrameGeometry, "bom"),
            frame_material=_require_enum(bom_raw, "frame_material", MaterialType, "bom"),
            mount_material=_require_enum(bom_raw, "mount_material", MaterialType, "bom"),
            motor_count=_require_int(bom_raw, "motor_count", "bom"),
            cw_prop_count=_require_int(bom_raw, "cw_prop_count", "bom"),
            ccw_prop_count=_require_int(bom_raw, "ccw_prop_count", "bom"),
            has_esc_4in1=_require_bool(bom_raw, "has_esc_4in1", "bom"),
            has_flight_controller=_require_bool(bom_raw, "has_flight_controller", "bom"),
            has_camera=_require_bool(bom_raw, "has_camera", "bom"),
            has_vtx=_require_bool(bom_raw, "has_vtx", "bom"),
            has_elrs_receiver=_require_bool(bom_raw, "has_elrs_receiver", "bom"),
            has_lipo_battery=_require_bool(bom_raw, "has_lipo_battery", "bom"),
            camera_ecosystem=_require_enum(bom_raw, "camera_ecosystem", VideoEcosystem, "bom"),
            vtx_ecosystem=_require_enum(bom_raw, "vtx_ecosystem", VideoEcosystem, "bom"),
            goggles_ecosystem=_require_enum(bom_raw, "goggles_ecosystem", VideoEcosystem, "bom"),
            mechanical_assembly_done=_require_bool(bom_raw, "mechanical_assembly_done", "bom"),
        ),
        powertrain=PowertrainSpec(
            motor_kv=_require_int(power_raw, "motor_kv", "powertrain"),
            lipo_cells=_require_int(power_raw, "lipo_cells", "powertrain"),
            all_up_weight_grams=_require_float(power_raw, "all_up_weight_grams", "powertrain"),
            max_thrust_per_motor_grams=_require_float(
                power_raw, "max_thrust_per_motor_grams", "powertrain"
            ),
        ),
        bench=BenchSafetySpec(
            continuity_status=_require_enum(
                bench_raw, "continuity_status", ContinuityStatus, "bench"
            ),
            low_esr_capacitor_voltage=_require_int(bench_raw, "low_esr_capacitor_voltage", "bench"),
            smoke_stopper_used=_require_bool(bench_raw, "smoke_stopper_used", "bench"),
            props_installed=_require_bool(bench_raw, "props_installed", "bench"),
            props_installed_only_at_field=_require_bool(
                bench_raw, "props_installed_only_at_field", "bench"
            ),
            soldering_done=_require_bool(bench_raw, "soldering_done", "bench"),
            smoke_stopper_tripped=_require_bool(bench_raw, "smoke_stopper_tripped", "bench"),
            vtx_antenna_connected=_require_bool(bench_raw, "vtx_antenna_connected", "bench"),
            vtx_powered=_require_bool(bench_raw, "vtx_powered", "bench"),
        ),
        firmware=FirmwareSpec(
            rx_protocol=_require_str(fw_raw, "rx_protocol", "firmware"),
            arm_channel=_require_str(fw_raw, "arm_channel", "firmware"),
            esc_protocol=_require_str(fw_raw, "esc_protocol", "firmware"),
            failsafe_tested_props_off=_require_bool(
                fw_raw, "failsafe_tested_props_off", "firmware"
            ),
            failsafe_motors_stopped=_require_bool(fw_raw, "failsafe_motors_stopped", "firmware"),
            diff_all_backup_saved=_require_bool(fw_raw, "diff_all_backup_saved", "firmware"),
        ),
        radio=RadioSpec(
            channel_order=_require_str(radio_raw, "channel_order", "radio"),
            elrs_tx_version=_require_str(radio_raw, "elrs_tx_version", "radio"),
            elrs_rx_version=_require_str(radio_raw, "elrs_rx_version", "radio"),
        ),
        lipo_preflight=LipoAndPreflightSpec(
            min_cell_voltage=_require_float(lipo_raw, "min_cell_voltage", "lipo_preflight"),
            landing_cell_voltage=_require_float(lipo_raw, "landing_cell_voltage", "lipo_preflight"),
            storage_cell_voltage=_require_float(lipo_raw, "storage_cell_voltage", "lipo_preflight"),
            balanced_charge_in_lipo_bag=_require_bool(
                lipo_raw, "balanced_charge_in_lipo_bag", "lipo_preflight"
            ),
            simulator_hours_completed=_require_float(
                lipo_raw, "simulator_hours_completed", "lipo_preflight"
            ),
            no_swelling_or_damage=_require_bool(
                lipo_raw, "no_swelling_or_damage", "lipo_preflight"
            ),
            max_cell_delta_mv=_require_int(lipo_raw, "max_cell_delta_mv", "lipo_preflight"),
        ),
        flight_ops=FlightAndPostCrashSpec(
            initial_flight_mode=_require_enum(
                flight_raw, "initial_flight_mode", FlightMode, "flight_ops"
            ),
            visual_observer_present=_require_bool(
                flight_raw, "visual_observer_present", "flight_ops"
            ),
            aircraft_registered=_require_bool(flight_raw, "aircraft_registered", "flight_ops"),
            post_crash_sequence=_require_str_tuple(flight_raw, "post_crash_sequence", "flight_ops"),
            fpv_goggles_used=_require_bool(flight_raw, "fpv_goggles_used", "flight_ops"),
            local_rules_verified=_require_bool(flight_raw, "local_rules_verified", "flight_ops"),
        ),
    )


def parse_manifest_json(raw_text: str, source_label: str = "<string>") -> FpvBuildManifest:
    """Faz parsing estrito de texto JSON rejeitando BOM UTF-8, vazio, não-NFC e chaves duplicadas."""
    if raw_text.startswith("\ufeff"):
        raise FpvSafetyError(
            f"FAIL_CLOSED: BOM UTF-8 rejeitado em {source_label} sob paridade F0.1."
        )
    if not raw_text.strip():
        raise FpvSafetyError(f"FAIL_CLOSED: entrada vazia rejeitada em {source_label}.")
    if not unicodedata.is_normalized("NFC", raw_text):
        raise FpvSafetyError(
            f"FAIL_CLOSED: entrada fora da forma normal Unicode NFC rejeitada em {source_label}."
        )
    try:
        payload = json.loads(raw_text, object_pairs_hook=_reject_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise FpvSafetyError(f"JSON inválido em {source_label}: {exc}") from exc
    _validate_nfc_recursive(payload)
    return parse_manifest(payload)


def load_manifest(path: Path) -> FpvBuildManifest:
    """Lê um manifesto JSON em disco de forma fail-closed."""
    if not path.is_file():
        raise FpvSafetyError(f"Manifesto não encontrado: {path}")
    try:
        raw_text = path.read_text(encoding="utf-8")
    except OSError as exc:
        raise FpvSafetyError(f"Falha ao ler manifesto {path}: {exc}") from exc
    return parse_manifest_json(raw_text, source_label=str(path))


def _parse_major_version(version: str) -> int | None:
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    major = int(match.group(1))
    return major if major >= 1 else None


_FRAME_SIZE_RANGE_BY_CLASS: dict[DroneClass, tuple[float, float]] = {
    DroneClass.TINY_WHOOP: (0.5, 2.5),
    DroneClass.MICRO_3_INCH: (2.5, 3.5),
    DroneClass.FREESTYLE_5_INCH: (4.5, 5.5),
    DroneClass.RACING_5_INCH: (4.5, 5.5),
    DroneClass.LONG_RANGE_7_INCH: (6.5, 8.0),
}


def _voltage_to_mv_fail_closed(volts: float, *, max_volts: float) -> int:
    """Converte tensão (V) para milivolts (mV) de forma conservadora fail-closed."""
    scaled = volts * 1000.0
    if volts > max_volts:
        return math.ceil(scaled)
    return math.floor(scaled)


def _compute_thrust_to_weight_ratio(manifest: FpvBuildManifest) -> float:
    bom = manifest.bom
    pt = manifest.powertrain
    if pt.all_up_weight_grams <= 0 or pt.max_thrust_per_motor_grams <= 0 or bom.motor_count <= 0:
        return 0.0
    total_thrust = bom.motor_count * pt.max_thrust_per_motor_grams
    return math.floor((total_thrust / pt.all_up_weight_grams) * 1000) / 1000.0


def _validate_python_schema_extensions(manifest: FpvBuildManifest) -> list[SafetyViolation]:
    """Valida exclusivamente campos do contrato Python sem representação em `arkhe.fpv.gate.v1`."""
    bom = manifest.bom
    bench = manifest.bench
    cells = manifest.powertrain.lipo_cells
    violations: list[SafetyViolation] = []

    stage1 = PipelineStage.STAGE_1_MISSION_AND_BOM
    if bom.frame_size_inches <= 0:
        violations.append(
            SafetyViolation(
                stage1,
                "INVALID_FRAME_SIZE",
                f"Tamanho do frame inválido: {bom.frame_size_inches} polegadas.",
            )
        )
    else:
        min_size, max_size = _FRAME_SIZE_RANGE_BY_CLASS[bom.drone_class]
        if not (min_size <= bom.frame_size_inches <= max_size):
            violations.append(
                SafetyViolation(
                    PipelineStage.STAGE_2_FRAME_AND_VIDEO,
                    "FRAME_SIZE_CLASS_MISMATCH",
                    f'Tamanho do frame ({bom.frame_size_inches}") incompatível com a classe '
                    f'{bom.drone_class.value} (esperado {min_size}"–{max_size}").',
                )
            )
    if bom.motor_count != 4:
        violations.append(
            SafetyViolation(
                stage1,
                "BOM_MOTOR_COUNT_INVALID",
                f"Quadricóptero FPV exige exatamente 4 motores; informado {bom.motor_count}.",
            )
        )
    if bom.cw_prop_count != 2 or bom.ccw_prop_count != 2:
        violations.append(
            SafetyViolation(
                stage1,
                "BOM_PROP_BALANCE_INVALID",
                "Lista de peças exige exatamente 2 hélices CW e 2 hélices CCW "
                f"(informado CW={bom.cw_prop_count}, CCW={bom.ccw_prop_count}).",
            )
        )

    required_parts = (
        (bom.has_esc_4in1, "BOM_MISSING_ESC_4IN1", "ESC 4-em-1 ausente na lista de peças."),
        (
            bom.has_flight_controller,
            "BOM_MISSING_FC",
            "Controladora de voo (FC) ausente na lista de peças.",
        ),
        (bom.has_camera, "BOM_MISSING_CAMERA", "Câmera FPV ausente na lista de peças."),
        (bom.has_vtx, "BOM_MISSING_VTX", "VTX / Air Unit ausente na lista de peças."),
        (
            bom.has_elrs_receiver,
            "BOM_MISSING_ELRS_RX",
            "Receptor ExpressLRS (ELRS) ausente na lista de peças.",
        ),
        (bom.has_lipo_battery, "BOM_MISSING_LIPO", "Bateria LiPo ausente na lista de peças."),
    )
    for present, code, msg in required_parts:
        if not present:
            violations.append(SafetyViolation(stage1, code, msg))

    if bom.camera_ecosystem != bom.vtx_ecosystem and bom.vtx_ecosystem == bom.goggles_ecosystem:
        violations.append(
            SafetyViolation(
                PipelineStage.STAGE_2_FRAME_AND_VIDEO,
                "VIDEO_ECOSYSTEM_MISMATCH",
                "Ecossistema de vídeo incompatível: câmera="
                f"{bom.camera_ecosystem.value}, VTX={bom.vtx_ecosystem.value}, "
                f"óculos={bom.goggles_ecosystem.value}.",
            )
        )

    min_cap_voltage = 35 if cells >= 6 else (25 if cells >= 4 else 16)
    if bench.low_esr_capacitor_voltage < min_cap_voltage:
        violations.append(
            SafetyViolation(
                PipelineStage.STAGE_4_BENCH_SAFETY,
                "LOW_ESR_CAPACITOR_UNDERRATED",
                f"Capacitor low-ESR de {bench.low_esr_capacitor_voltage} V insuficiente para "
                f"{cells}S (mínimo obrigatório: {min_cap_voltage} V).",
            )
        )

    return violations


def _translate_rust_violation(
    item: Mapping[str, Any],
    manifest: FpvBuildManifest,
    twr: float,
) -> SafetyViolation:
    """Traduz uma violação canônica do `arkhe-fpv-gate` para `SafetyViolation` Python."""
    rust_code = str(item["code"])
    rust_stage = str(item["stage"])
    stage = _RUST_STAGE_MAP.get(rust_stage, PipelineStage.STAGE_8_FLIGHT_AND_POST_CRASH)
    raw_lock = item.get("lock")
    lock_id = _RUST_LOCK_MAP.get(str(raw_lock)) if raw_lock is not None else None
    message = str(item["message"])

    if rust_code == "FPV_THRUST_TO_WEIGHT_TOO_LOW":
        if twr < 2.0:
            code = "THRUST_TO_WEIGHT_BELOW_MINIMUM"
        elif manifest.bom.drone_class == DroneClass.RACING_5_INCH:
            code = "THRUST_TO_WEIGHT_BELOW_RACING"
        else:
            code = "THRUST_TO_WEIGHT_BELOW_FREESTYLE"
    elif rust_code == "FPV_STAGE5_FC_ESC_SETUP_INCOMPLETE":
        if not manifest.firmware.diff_all_backup_saved:
            code = "DIFF_ALL_BACKUP_MISSING"
        else:
            code = "FIRMWARE_ESC_PROTOCOL_INVALID"
    elif rust_code in (
        "FPV_LOCK_L5_MIN_CELL_VOLTAGE_OUT_OF_RANGE",
        "FPV_LOCK_L5_CURRENT_CELL_VOLTAGE_OUT_OF_RANGE",
    ):
        code = (
            "LIPO_ABOVE_ABSOLUTE_MAX"
            if manifest.lipo_preflight.min_cell_voltage > 4.2
            else "LIPO_BELOW_ABSOLUTE_MIN"
        )
    elif rust_code == "FPV_STAGE8_SIMULATOR_HOURS_REQUIRED":
        code = "SIMULATOR_PREFLIGHT_REQUIRED"
        stage = PipelineStage.STAGE_7_LIPO_AND_PREFLIGHT
    else:
        code = _RUST_VIOLATION_CODE_MAP.get(rust_code, rust_code)

    return SafetyViolation(stage=stage, code=code, message=message, lock_id=lock_id)


def validate_manifest(manifest: FpvBuildManifest) -> ValidationReport:
    """Delega a validação determinística das 8 etapas e 6 travas ao binário `arkhe-fpv-gate`."""
    twr = _compute_thrust_to_weight_ratio(manifest)
    _, verdict = evaluate_with_arkhe_fpv_gate(manifest)

    raw_violations = verdict.get("violations", [])
    if not isinstance(raw_violations, list):
        raise FpvSafetyError(
            "FAIL_CLOSED: campo `violations` inválido na saída JSON do `arkhe-fpv-gate`."
        )

    by_stage: dict[PipelineStage, list[SafetyViolation]] = {stage: [] for stage in PipelineStage}
    for violation in _validate_python_schema_extensions(manifest):
        by_stage[violation.stage].append(violation)
    for item in raw_violations:
        translated = _translate_rust_violation(item, manifest, twr)
        by_stage[translated.stage].append(translated)

    stages = tuple(
        StageResult(
            stage=stage,
            passed=not by_stage[stage],
            violations=tuple(by_stage[stage]),
        )
        for stage in PipelineStage
    )
    all_violations = tuple(v for result in stages for v in result.violations)
    rust_approved = verdict.get("decision") == "approved"
    return ValidationReport(
        build_name=manifest.build_name,
        passed=rust_approved and not all_violations,
        stages=stages,
        violations=all_violations,
        thrust_to_weight_ratio=twr,
    )


def enforce_manifest(manifest: FpvBuildManifest) -> ValidationReport:
    """Valida o manifesto e dispara FpvSafetyError (fail-closed) se houver violações."""
    report = validate_manifest(manifest)
    if not report.passed:
        first = report.violations[0]
        raise FpvSafetyError(
            f"Build '{manifest.build_name}' reprovado em {len(report.violations)} verificação(ões): "
            f"{first.code} — {first.message}",
            stage=first.stage,
            lock_id=first.lock_id,
            violations=report.violations,
        )
    return report


def to_canonical_arkhe_fpv_gate_manifest(manifest: FpvBuildManifest) -> dict[str, Any]:
    """Traduz FpvBuildManifest Python para o esquema canônico `arkhe.fpv.gate.v1` (F0.1)."""
    bom = manifest.bom
    pt = manifest.powertrain
    bench = manifest.bench
    fw = manifest.firmware
    radio = manifest.radio
    lipo = manifest.lipo_preflight
    ops = manifest.flight_ops

    if bom.drone_class == DroneClass.TINY_WHOOP:
        airframe_class = "tiny_whoop"
        flight_profile = "cruise"
    elif bom.drone_class == DroneClass.MICRO_3_INCH:
        airframe_class = "micro_3_inch"
        flight_profile = "cruise"
    elif bom.drone_class == DroneClass.RACING_5_INCH:
        airframe_class = "racing_5_inch"
        flight_profile = "racing"
    elif bom.drone_class == DroneClass.LONG_RANGE_7_INCH:
        airframe_class = "seven_inch6s"
        flight_profile = "cruise"
    else:
        airframe_class = "five_inch4s" if pt.lipo_cells == 4 else "five_inch6s"
        flight_profile = "freestyle"

    frame_material = (
        "carbon_fiber"
        if bom.frame_material == MaterialType.CARBON_FIBER
        else "rigid_printed_plastic"
    )
    mounts_material = "tpu" if bom.mount_material == MaterialType.TPU else "rigid_plastic"

    total_thrust = bom.motor_count * pt.max_thrust_per_motor_grams
    twr_milli = (
        math.floor((total_thrust / pt.all_up_weight_grams) * 1000)
        if pt.all_up_weight_grams > 0 and total_thrust > 0
        else 0
    )

    tx_major = _parse_major_version(radio.elrs_tx_version) or 0
    rx_major = _parse_major_version(radio.elrs_rx_version) or 0

    radio_proto = fw.rx_protocol.lower()
    if radio_proto not in {"crsf", "sbus", "ibus", "ppm"}:
        radio_proto = "sbus"

    channel_order = radio.channel_order.lower()
    if channel_order not in {"aetr", "taer", "reta"}:
        channel_order = "taer"

    min_mv = _voltage_to_mv_fail_closed(lipo.min_cell_voltage, max_volts=4.2)
    landing_mv = _voltage_to_mv_fail_closed(lipo.landing_cell_voltage, max_volts=3.7)
    storage_mv = _voltage_to_mv_fail_closed(lipo.storage_cell_voltage, max_volts=3.85)
    current_mv = max(min_mv, 4180) if min_mv <= 4200 else min_mv

    sim_hours_int = max(0, math.floor(lipo.simulator_hours_completed))

    return {
        "schema_version": _CANONICAL_SCHEMA_VERSION,
        "build_id": manifest.build_name,
        "airframe_class": airframe_class,
        "flight_profile": flight_profile,
        "all_up_weight_grams": max(0, math.ceil(pt.all_up_weight_grams)),
        "battery_cells": pt.lipo_cells,
        "motor_kv": pt.motor_kv,
        "thrust_to_weight_milli": twr_milli,
        "vtx_system": _VIDEO_SYSTEM_MAP[bom.vtx_ecosystem],
        "goggles_system": _VIDEO_SYSTEM_MAP[bom.goggles_ecosystem],
        "frame_material": frame_material,
        "mounts_material": mounts_material,
        "fc_firmware": "betaflight",
        "esc_firmware": "bluejay",
        "radio": {
            "protocol": radio_proto,
            "channel_order": channel_order,
            "tx_major_version": tx_major,
            "rx_major_version": rx_major,
        },
        "stages": {
            "mechanical_assembly_done": bom.mechanical_assembly_done,
            "soldering_done": bench.soldering_done,
            "fc_and_esc_setup_done": fw.diff_all_backup_saved and fw.esc_protocol == "DShot600",
        },
        "bench_locks": {
            "props_removed_on_bench": not bench.props_installed,
            "props_installed_only_at_field": bench.props_installed_only_at_field,
            "continuity_short_beep_only": (
                bench.continuity_status == ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY
            ),
            "continuous_short_detected": (
                bench.continuity_status == ContinuityStatus.CONTINUOUS_SHORT
            ),
            "smoke_stopper_used": bench.smoke_stopper_used,
            "smoke_stopper_tripped": bench.smoke_stopper_tripped,
            "vtx_antenna_attached_before_power": bench.vtx_antenna_connected,
            "aux1_arm_configured": fw.arm_channel == "AUX1",
            "tx_power_off_tested": fw.failsafe_tested_props_off,
            "all_motors_stopped_on_failsafe": fw.failsafe_motors_stopped,
        },
        "lipo_telemetry": {
            "cell_count": pt.lipo_cells,
            "current_cell_voltage_mv": current_mv,
            "min_cell_voltage_mv": min_mv,
            "landing_cell_voltage_mv": landing_mv,
            "storage_cell_voltage_mv": storage_mv,
            "max_cell_delta_mv": lipo.max_cell_delta_mv,
            "balanced_charging_verified": lipo.balanced_charge_in_lipo_bag,
            "fireproof_bag_or_surface_used": lipo.balanced_charge_in_lipo_bag,
            "no_swelling_or_damage": lipo.no_swelling_or_damage,
        },
        "regulatory": {
            "local_rules_verified": ops.local_rules_verified,
            "aircraft_registered": ops.aircraft_registered,
            "registration_id": "PR-ARKHE-CANON" if ops.aircraft_registered else None,
            "fpv_goggles_used": ops.fpv_goggles_used,
            "visual_observer_assigned": ops.visual_observer_present,
        },
        "preflight_ops": {
            "simulator_hours_completed": sim_hours_int,
            "initial_flight_mode": ops.initial_flight_mode.value,
            "post_crash_sequence": list(ops.post_crash_sequence),
        },
    }


ARKHE_FPV_GATE_BIN_ENV = "ARKHE_FPV_GATE_BIN"
ARKHE_FPV_REQUIRE_RUST_PARITY_ENV = "ARKHE_FPV_REQUIRE_RUST_PARITY"
_TRUTHY_ENV_VALUES = frozenset({"1", "true", "yes"})


def is_rust_parity_required(env: Mapping[str, str] | None = None) -> bool:
    """Retorna True quando o ambiente exige paridade fail-closed com `arkhe-fpv-gate`.

    Contrato de variáveis de ambiente:
    - `CI`: quando definida como `1`, `true` ou `yes`, exige paridade Rust obrigatória.
    - `ARKHE_FPV_REQUIRE_RUST_PARITY`: quando definida como `1`, `true` ou `yes`,
      exige paridade Rust obrigatória mesmo fora de CI.
    """
    source = os.environ if env is None else env
    ci_flag = source.get("CI", "").strip().lower() in _TRUTHY_ENV_VALUES
    parity_flag = (
        source.get(ARKHE_FPV_REQUIRE_RUST_PARITY_ENV, "").strip().lower() in _TRUTHY_ENV_VALUES
    )
    return ci_flag or parity_flag


def find_arkhe_fpv_gate_binary() -> Path | None:
    """Localiza o binário canônico `arkhe-fpv-gate` via env, target local ou PATH.

    Contrato de variáveis de ambiente:
    - `ARKHE_FPV_GATE_BIN`: caminho explícito para o executável `arkhe-fpv-gate`.
      Quando definida (não vazia), desabilita o fallback implícito para `target/` e `PATH`
      e retorna `None` se o arquivo não existir (comportamento fail-closed).
    - `ARKHE_FPV_REQUIRE_RUST_PARITY`: controla a obrigatoriedade da paridade Rust
      em conjunto com `CI` (ver `is_rust_parity_required`).
    """
    env_bin = os.environ.get(ARKHE_FPV_GATE_BIN_ENV, "").strip()
    if env_bin:
        candidate = Path(env_bin)
        return candidate if candidate.is_file() else None
    repo_root = _LABS_ROOT.parent
    for profile in ("debug", "release"):
        candidate = repo_root / "target" / profile / "arkhe-fpv-gate"
        if candidate.is_file():
            return candidate
    which_bin = shutil.which("arkhe-fpv-gate")
    if which_bin:
        return Path(which_bin)
    return None


def _resolve_arkhe_fpv_gate_binary() -> Path:
    """Localiza (ou compila sob demanda) o binário canônico `arkhe-fpv-gate`."""
    existing = find_arkhe_fpv_gate_binary()
    if existing is not None:
        return existing

    env_bin = os.environ.get(ARKHE_FPV_GATE_BIN_ENV, "").strip()
    if env_bin:
        raise FpvSafetyError(
            f"FAIL_CLOSED: binário canônico configurado em {ARKHE_FPV_GATE_BIN_ENV} não existe: "
            f"{env_bin}"
        )

    repo_root = _LABS_ROOT.parent
    build = subprocess.run(
        ["cargo", "build", "-p", "arkhe-fpv-gate", "--bin", "arkhe-fpv-gate"],
        cwd=repo_root,
        capture_output=True,
        text=True,
        check=False,
    )
    built = repo_root / "target" / "debug" / "arkhe-fpv-gate"
    if build.returncode == 0 and built.is_file():
        return built
    raise FpvSafetyError(
        "FAIL_CLOSED: binário canônico `arkhe-fpv-gate` indisponível para delegação: "
        f"{build.stderr.strip()}"
    )


def evaluate_with_arkhe_fpv_gate(
    manifest: FpvBuildManifest,
    *,
    binary: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Delega a avaliação de um manifesto ao binário canônico Rust `arkhe-fpv-gate`."""
    gate_bin = binary or _resolve_arkhe_fpv_gate_binary()
    canonical_payload = to_canonical_arkhe_fpv_gate_manifest(manifest)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", encoding="utf-8", delete=False
    ) as tmp:
        json.dump(canonical_payload, tmp, ensure_ascii=False)
        tmp_path = Path(tmp.name)
    try:
        proc = subprocess.run(
            [str(gate_bin), "validate", "--manifest", str(tmp_path), "--format", "json"],
            capture_output=True,
            text=True,
            encoding="utf-8",
            check=False,
        )
    except OSError as exc:
        raise FpvSafetyError(
            f"FAIL_CLOSED: falha ao executar binário `arkhe-fpv-gate` em {gate_bin}: {exc}"
        ) from exc
    finally:
        tmp_path.unlink(missing_ok=True)
    if proc.returncode == 1 or not proc.stdout.strip():
        raise FpvSafetyError(
            f"FAIL_CLOSED: `arkhe-fpv-gate` rejeitou o manifesto sob F0.1: {proc.stderr.strip()}"
        )
    return proc.returncode, json.loads(proc.stdout)


def _json_default(obj: Any) -> Any:
    if isinstance(obj, Enum):
        return obj.value
    raise TypeError(f"Tipo não serializável: {type(obj)!r}")


def build_parser() -> argparse.ArgumentParser:
    """Constrói o parser CLI fail-closed para validação de manifestos FPV."""
    parser = argparse.ArgumentParser(
        prog="aerial-fpv-validator",
        description="Validador determinístico fail-closed das 8 etapas e 6 travas FPV.",
    )
    parser.add_argument(
        "manifest",
        type=Path,
        help="Caminho para o arquivo JSON do manifesto de build FPV.",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    """Ponto de entrada CLI: retorna 0 se aprovado, 1 em violação, 2 em erro de schema/IO."""
    args = build_parser().parse_args(argv)
    try:
        manifest = load_manifest(args.manifest)
        report = validate_manifest(manifest)
    except FpvSafetyError as exc:
        print(f"ERRO FAIL-CLOSED: {exc}", file=sys.stderr)
        return 2

    print(json.dumps(asdict(report), indent=2, ensure_ascii=False, default=_json_default))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
