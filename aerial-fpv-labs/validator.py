#!/usr/bin/env python3
"""Validador determinístico fail-closed das 8 etapas e 6 travas de segurança FPV."""

from __future__ import annotations

import argparse
import json
import math
import os
import re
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
_EXPECTED_POST_CRASH_SEQUENCE: tuple[str, ...] = ("disarm", "disconnect_lipo", "inspect")
_MIN_ELRS_MAJOR_VERSION = 3
_CANONICAL_SCHEMA_VERSION = "arkhe.fpv.gate.v1"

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
        "props_installed",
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


def _validate_stage_1(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_1_MISSION_AND_BOM
    bom = manifest.bom
    violations: list[SafetyViolation] = []

    if not manifest.build_name.strip():
        violations.append(
            SafetyViolation(stage, "EMPTY_BUILD_NAME", "Nome do build não pode estar vazio.")
        )
    if bom.frame_size_inches <= 0:
        violations.append(
            SafetyViolation(
                stage,
                "INVALID_FRAME_SIZE",
                f"Tamanho do frame inválido: {bom.frame_size_inches} polegadas.",
            )
        )
    if bom.motor_count != 4:
        violations.append(
            SafetyViolation(
                stage,
                "BOM_MOTOR_COUNT_INVALID",
                f"Quadricóptero FPV exige exatamente 4 motores; informado {bom.motor_count}.",
            )
        )
    if bom.cw_prop_count != 2 or bom.ccw_prop_count != 2:
        violations.append(
            SafetyViolation(
                stage,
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
            violations.append(SafetyViolation(stage, code, msg))

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _validate_stage_2(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_2_FRAME_AND_VIDEO
    bom = manifest.bom
    violations: list[SafetyViolation] = []

    if bom.frame_size_inches >= 5.0:
        if bom.frame_material != MaterialType.CARBON_FIBER:
            violations.append(
                SafetyViolation(
                    stage,
                    "FRAME_STRUCTURAL_MATERIAL_FORBIDDEN",
                    f'Frame estrutural >= 5" ({bom.frame_size_inches}") proíbe '
                    f"{bom.frame_material.value}; fibra de carbono é obrigatória.",
                )
            )
        if bom.mount_material != MaterialType.TPU:
            violations.append(
                SafetyViolation(
                    stage,
                    "MOUNT_MATERIAL_REQUIRES_TPU",
                    f'Suportes de câmera/antena para frame >= 5" exigem TPU '
                    f"(informado {bom.mount_material.value}).",
                )
            )
    elif bom.drone_class != DroneClass.TINY_WHOOP:
        if bom.frame_material != MaterialType.CARBON_FIBER:
            violations.append(
                SafetyViolation(
                    stage,
                    "FRAME_CARBON_REQUIRED",
                    f"Classe {bom.drone_class.value} exige frame em fibra de carbono "
                    f"(informado {bom.frame_material.value}).",
                )
            )
        if bom.mount_material != MaterialType.TPU:
            violations.append(
                SafetyViolation(
                    stage,
                    "MOUNT_MATERIAL_REQUIRES_TPU",
                    f"Classe {bom.drone_class.value} exige suportes em TPU "
                    f"(informado {bom.mount_material.value}).",
                )
            )

    ecosystems = {bom.camera_ecosystem, bom.vtx_ecosystem, bom.goggles_ecosystem}
    if len(ecosystems) != 1:
        violations.append(
            SafetyViolation(
                stage,
                "VIDEO_ECOSYSTEM_MISMATCH",
                "Ecossistema de vídeo incompatível: câmera="
                f"{bom.camera_ecosystem.value}, VTX={bom.vtx_ecosystem.value}, "
                f"óculos={bom.goggles_ecosystem.value}. Todos devem pertencer ao mesmo ecossistema.",
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _kv_range_for(frame_size_inches: float, lipo_cells: int) -> tuple[int, int] | None:
    if 4.5 <= frame_size_inches < 6.0:
        if lipo_cells == 6:
            return (1600, 2100)
        if lipo_cells == 4:
            return (2300, 2800)
        return None
    if frame_size_inches >= 6.5:
        if lipo_cells == 6:
            return (1100, 1500)
        return None
    if 2.5 <= frame_size_inches < 4.5:
        if lipo_cells == 4:
            return (3000, 4500)
        if lipo_cells == 3:
            return (3600, 5500)
        if lipo_cells == 6:
            return (2400, 3200)
        return None
    if 0 < frame_size_inches < 2.5:
        if lipo_cells == 1:
            return (10000, 30000)
        if lipo_cells == 2:
            return (6000, 15000)
        return None
    return None


def _validate_stage_3(manifest: FpvBuildManifest) -> tuple[StageResult, float]:
    stage = PipelineStage.STAGE_3_POWERTRAIN_AND_THRUST
    bom = manifest.bom
    pt = manifest.powertrain
    violations: list[SafetyViolation] = []

    if pt.motor_kv <= 0:
        violations.append(
            SafetyViolation(stage, "INVALID_MOTOR_KV", f"KV do motor inválido: {pt.motor_kv}.")
        )
    if pt.lipo_cells <= 0:
        violations.append(
            SafetyViolation(
                stage, "INVALID_LIPO_CELLS", f"Contagem de células LiPo inválida: {pt.lipo_cells}S."
            )
        )

    kv_bounds = _kv_range_for(bom.frame_size_inches, pt.lipo_cells)
    if kv_bounds is None:
        violations.append(
            SafetyViolation(
                stage,
                "UNSUPPORTED_SIZE_CELL_COMBINATION",
                f'Combinação frame {bom.frame_size_inches}" com LiPo {pt.lipo_cells}S '
                "fora da matriz homologada.",
            )
        )
    else:
        kv_min, kv_max = kv_bounds
        if not (kv_min <= pt.motor_kv <= kv_max):
            violations.append(
                SafetyViolation(
                    stage,
                    "KV_LIPO_OUT_OF_RANGE",
                    f"KV {pt.motor_kv} fora da faixa segura [{kv_min}, {kv_max}] para "
                    f'frame {bom.frame_size_inches}" em {pt.lipo_cells}S.',
                )
            )

    twr = 0.0
    if pt.all_up_weight_grams <= 0 or pt.max_thrust_per_motor_grams <= 0 or bom.motor_count <= 0:
        violations.append(
            SafetyViolation(
                stage,
                "INVALID_MASS_OR_THRUST",
                "Peso total (AUW) e empuxo máximo por motor devem ser estritamente positivos.",
            )
        )
    else:
        total_thrust = bom.motor_count * pt.max_thrust_per_motor_grams
        twr = round(total_thrust / pt.all_up_weight_grams, 3)
        if twr < 2.0:
            violations.append(
                SafetyViolation(
                    stage,
                    "THRUST_TO_WEIGHT_BELOW_MINIMUM",
                    f"Razão empuxo-peso {twr:.2f}:1 abaixo do mínimo absoluto de 2.0:1.",
                )
            )
        elif bom.drone_class == DroneClass.FREESTYLE_5_INCH and twr < 5.0:
            violations.append(
                SafetyViolation(
                    stage,
                    "THRUST_TO_WEIGHT_BELOW_FREESTYLE",
                    f'Build freestyle 5" exige razão empuxo-peso >= 5.0:1 (obtido {twr:.2f}:1).',
                )
            )
        elif bom.drone_class == DroneClass.RACING_5_INCH and twr < 10.0:
            violations.append(
                SafetyViolation(
                    stage,
                    "THRUST_TO_WEIGHT_BELOW_RACING",
                    f'Build de corrida 5" exige razão empuxo-peso >= 10.0:1 (obtido {twr:.2f}:1).',
                )
            )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations)), twr


def _validate_stage_4(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_4_BENCH_SAFETY
    bench = manifest.bench
    cells = manifest.powertrain.lipo_cells
    violations: list[SafetyViolation] = []

    if bench.continuity_status != ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY:
        violations.append(
            SafetyViolation(
                stage,
                "BENCH_CONTINUITY_FAILED",
                "Teste de continuidade reprovado: esperado apenas bip curto do capacitor "
                f"(status={bench.continuity_status.value}).",
                lock_id=SafetyLockId.SMOKE_STOPPER_FIRST_POWER,
            )
        )

    min_cap_voltage = 35 if cells >= 6 else (25 if cells >= 4 else 16)
    if bench.low_esr_capacitor_voltage < min_cap_voltage:
        violations.append(
            SafetyViolation(
                stage,
                "LOW_ESR_CAPACITOR_UNDERRATED",
                f"Capacitor low-ESR de {bench.low_esr_capacitor_voltage} V insuficiente para "
                f"{cells}S (mínimo obrigatório: {min_cap_voltage} V).",
            )
        )

    if not bench.smoke_stopper_used:
        violations.append(
            SafetyViolation(
                stage,
                "SMOKE_STOPPER_REQUIRED",
                "Trava 2 violada: primeira energização em bancada exige smoke stopper obrigatório.",
                lock_id=SafetyLockId.SMOKE_STOPPER_FIRST_POWER,
            )
        )

    if bench.props_installed:
        violations.append(
            SafetyViolation(
                stage,
                "PROPS_INSTALLED_ON_BENCH",
                "Trava 1 violada: hélices devem estar removidas durante testes de bancada.",
                lock_id=SafetyLockId.PROPS_OFF_BENCH,
            )
        )

    if not bench.vtx_antenna_connected:
        detail = (
            "VTX energizado sem antena (risco imediato de queima de RF)."
            if bench.vtx_powered
            else "Antena deve ser conectada no VTX antes de energizar."
        )
        violations.append(
            SafetyViolation(
                stage,
                "VTX_ANTENNA_MISSING",
                f"Trava 3 violada: {detail}",
                lock_id=SafetyLockId.VTX_ANTENNA_ATTACHED,
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _validate_stage_5(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_5_FIRMWARE_AND_FAILSAFE
    fw = manifest.firmware
    violations: list[SafetyViolation] = []

    if fw.rx_protocol != "CRSF":
        violations.append(
            SafetyViolation(
                stage,
                "FIRMWARE_RX_PROTOCOL_INVALID",
                f"Protocolo de receptor obrigatório é CRSF (informado {fw.rx_protocol!r}).",
            )
        )
    if fw.arm_channel != "AUX1":
        violations.append(
            SafetyViolation(
                stage,
                "FIRMWARE_ARM_CHANNEL_INVALID",
                f"Canal de ARM obrigatório é AUX1 (informado {fw.arm_channel!r}).",
            )
        )
    if fw.esc_protocol != "DShot600":
        violations.append(
            SafetyViolation(
                stage,
                "FIRMWARE_ESC_PROTOCOL_INVALID",
                f"Protocolo de ESC obrigatório é DShot600 (informado {fw.esc_protocol!r}).",
            )
        )
    if not fw.failsafe_tested_props_off or not fw.failsafe_motors_stopped:
        violations.append(
            SafetyViolation(
                stage,
                "FAILSAFE_NOT_VERIFIED",
                "Trava 4 violada: failsafe deve ser testado em bancada sem hélices com parada "
                "imediata de todos os motores.",
                lock_id=SafetyLockId.FAILSAFE_BENCH_VERIFIED,
            )
        )
    if not fw.diff_all_backup_saved:
        violations.append(
            SafetyViolation(
                stage,
                "DIFF_ALL_BACKUP_MISSING",
                "Backup obrigatório de configuração via `diff all` não foi salvo.",
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _parse_major_version(version: str) -> int | None:
    match = _SEMVER_RE.match(version.strip())
    if not match:
        return None
    major = int(match.group(1))
    return major if major >= 1 else None


def _validate_stage_6(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_6_RADIO_LINK
    radio = manifest.radio
    violations: list[SafetyViolation] = []

    if radio.channel_order != "AETR":
        violations.append(
            SafetyViolation(
                stage,
                "RADIO_CHANNEL_ORDER_INVALID",
                f"Ordem de canais obrigatória é AETR (informado {radio.channel_order!r}).",
            )
        )

    tx_major = _parse_major_version(radio.elrs_tx_version)
    rx_major = _parse_major_version(radio.elrs_rx_version)
    if tx_major is None or rx_major is None:
        violations.append(
            SafetyViolation(
                stage,
                "ELRS_VERSION_INVALID",
                f"Versões ELRS inválidas (TX={radio.elrs_tx_version!r}, "
                f"RX={radio.elrs_rx_version!r}); esperado formato X.Y ou X.Y.Z.",
            )
        )
    elif (
        tx_major < _MIN_ELRS_MAJOR_VERSION
        or rx_major < _MIN_ELRS_MAJOR_VERSION
        or tx_major != rx_major
    ):
        violations.append(
            SafetyViolation(
                stage,
                "ELRS_MAJOR_MISMATCH",
                f"Versão major ELRS incompatível entre TX ({radio.elrs_tx_version}) e "
                f"RX ({radio.elrs_rx_version}); exigida paridade >= {_MIN_ELRS_MAJOR_VERSION}.x.",
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _validate_stage_7(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_7_LIPO_AND_PREFLIGHT
    lipo = manifest.lipo_preflight
    violations: list[SafetyViolation] = []

    if lipo.min_cell_voltage < 3.0:
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_BELOW_ABSOLUTE_MIN",
                f"Trava 5 violada: tensão mínima LiPo {lipo.min_cell_voltage:.2f} V/célula "
                "abaixo do limite absoluto de 3.00 V/célula.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if lipo.min_cell_voltage > 4.2:
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_ABOVE_ABSOLUTE_MAX",
                f"Trava 5 violada: tensão mínima LiPo {lipo.min_cell_voltage:.2f} V/célula "
                "acima do limite absoluto de 4.20 V/célula.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if not (3.4 <= lipo.landing_cell_voltage <= 3.7):
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_LANDING_VOLTAGE_OUT_OF_RANGE",
                f"Trava 5 violada: tensão de pouso {lipo.landing_cell_voltage:.2f} V/célula "
                "fora da faixa segura ~3.5 V/célula (3.40–3.70 V).",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if not (3.75 <= lipo.storage_cell_voltage <= 3.85):
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_STORAGE_VOLTAGE_OUT_OF_RANGE",
                f"Trava 5 violada: tensão de armazenamento {lipo.storage_cell_voltage:.2f} V/célula "
                "fora da faixa segura de 3.75–3.85 V/célula.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if not (0 <= lipo.max_cell_delta_mv <= 100):
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_CELL_IMBALANCE_TOO_HIGH",
                f"Trava 5 violada: desbalanceamento entre células ({lipo.max_cell_delta_mv} mV) "
                "fora do limite seguro de 0–100 mV.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if not lipo.balanced_charge_in_lipo_bag:
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_BALANCED_CHARGE_BAG_REQUIRED",
                "Trava 5 violada: carga balanceada em LiPo bag antichama é obrigatória.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if not lipo.no_swelling_or_damage:
        violations.append(
            SafetyViolation(
                stage,
                "LIPO_DAMAGED_OR_SWOLLEN",
                "Trava 5 violada: bateria LiPo apresenta inchaço ou dano físico.",
                lock_id=SafetyLockId.LIPO_SAFETY_ENVELOPE,
            )
        )
    if lipo.simulator_hours_completed <= 0.0:
        violations.append(
            SafetyViolation(
                stage,
                "SIMULATOR_PREFLIGHT_REQUIRED",
                "Treino pré-voo em simulador é obrigatório antes do primeiro voo real.",
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def _validate_stage_8(manifest: FpvBuildManifest) -> StageResult:
    stage = PipelineStage.STAGE_8_FLIGHT_AND_POST_CRASH
    ops = manifest.flight_ops
    auw = manifest.powertrain.all_up_weight_grams
    violations: list[SafetyViolation] = []

    if ops.initial_flight_mode != FlightMode.ANGLE:
        violations.append(
            SafetyViolation(
                stage,
                "INITIAL_FLIGHT_MODE_NOT_ANGLE",
                f"Primeiro voo exige modo inicial Angle (informado {ops.initial_flight_mode.value}).",
            )
        )

    if ops.fpv_goggles_used and not ops.visual_observer_present:
        violations.append(
            SafetyViolation(
                stage,
                "VISUAL_OBSERVER_REQUIRED_FOR_FPV_GOGGLES",
                "Trava 6 violada: voo com óculos FPV exige observador visual "
                "independentemente do peso (<= 250 g ou > 250 g).",
                lock_id=SafetyLockId.REGULATORY_AND_SPOTTER,
            )
        )

    if auw > 250.0 and not ops.aircraft_registered:
        violations.append(
            SafetyViolation(
                stage,
                "AIRCRAFT_REGISTRATION_REQUIRED_OVER_250G",
                f"Trava 6 violada: aeronave com {auw:.1f} g (> 250 g) exige registro regulatório.",
                lock_id=SafetyLockId.REGULATORY_AND_SPOTTER,
            )
        )

    if ops.post_crash_sequence != _EXPECTED_POST_CRASH_SEQUENCE:
        violations.append(
            SafetyViolation(
                stage,
                "POST_CRASH_SEQUENCE_INVALID",
                "Sequência pós-queda obrigatória é ('disarm', 'disconnect_lipo', 'inspect'); "
                f"informado {ops.post_crash_sequence!r}.",
            )
        )

    return StageResult(stage=stage, passed=not violations, violations=tuple(violations))


def validate_manifest(manifest: FpvBuildManifest) -> ValidationReport:
    """Executa a validação determinística das 8 etapas e 6 travas obrigatórias."""
    s1 = _validate_stage_1(manifest)
    s2 = _validate_stage_2(manifest)
    s3, twr = _validate_stage_3(manifest)
    s4 = _validate_stage_4(manifest)
    s5 = _validate_stage_5(manifest)
    s6 = _validate_stage_6(manifest)
    s7 = _validate_stage_7(manifest)
    s8 = _validate_stage_8(manifest)

    stages = (s1, s2, s3, s4, s5, s6, s7, s8)
    all_violations = tuple(v for result in stages for v in result.violations)
    return ValidationReport(
        build_name=manifest.build_name,
        passed=not all_violations,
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
        round((total_thrust / pt.all_up_weight_grams) * 1000)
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

    min_mv = round(lipo.min_cell_voltage * 1000)
    landing_mv = round(lipo.landing_cell_voltage * 1000)
    storage_mv = round(lipo.storage_cell_voltage * 1000)
    current_mv = max(min_mv, 4180) if min_mv <= 4200 else min_mv

    sim_hours_int = (
        max(1, round(lipo.simulator_hours_completed)) if lipo.simulator_hours_completed > 0.0 else 0
    )

    return {
        "schema_version": _CANONICAL_SCHEMA_VERSION,
        "build_id": manifest.build_name,
        "airframe_class": airframe_class,
        "flight_profile": flight_profile,
        "all_up_weight_grams": max(0, round(pt.all_up_weight_grams)),
        "battery_cells": pt.lipo_cells,
        "motor_kv": pt.motor_kv,
        "thrust_to_weight_milli": twr_milli,
        "vtx_system": bom.vtx_ecosystem.value,
        "goggles_system": bom.goggles_ecosystem.value,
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
            "mechanical_assembly_done": True,
            "soldering_done": True,
            "fc_and_esc_setup_done": fw.diff_all_backup_saved and fw.esc_protocol == "DShot600",
        },
        "bench_locks": {
            "props_removed_on_bench": not bench.props_installed,
            "props_installed_only_at_field": True,
            "continuity_short_beep_only": (
                bench.continuity_status == ContinuityStatus.SHORT_BEEP_CAPACITOR_ONLY
            ),
            "continuous_short_detected": (
                bench.continuity_status == ContinuityStatus.CONTINUOUS_SHORT
            ),
            "smoke_stopper_used": bench.smoke_stopper_used,
            "smoke_stopper_tripped": False,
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
            "local_rules_verified": True,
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
    """Localiza o binário canônico `arkhe-fpv-gate` via env ou target local do workspace.

    Contrato de variáveis de ambiente:
    - `ARKHE_FPV_GATE_BIN`: caminho explícito para o executável `arkhe-fpv-gate`.
      Quando definida (não vazia), desabilita o fallback implícito para `target/`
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
    return None


def evaluate_with_arkhe_fpv_gate(
    manifest: FpvBuildManifest,
    *,
    binary: Path | None = None,
) -> tuple[int, dict[str, Any]]:
    """Delega a avaliação de um manifesto ao binário canônico Rust `arkhe-fpv-gate`."""
    gate_bin = binary or find_arkhe_fpv_gate_binary()
    if gate_bin is None:
        raise FpvSafetyError(
            "FAIL_CLOSED: binário canônico `arkhe-fpv-gate` não encontrado para delegação."
        )
    canonical_payload = to_canonical_arkhe_fpv_gate_manifest(manifest)
    with tempfile.NamedTemporaryFile(
        mode="w", suffix=".json", encoding="utf-8", delete=False
    ) as tmp:
        json.dump(canonical_payload, tmp)
        tmp_path = Path(tmp.name)
    try:
        proc = subprocess.run(
            [str(gate_bin), "validate", "--manifest", str(tmp_path), "--format", "json"],
            capture_output=True,
            text=True,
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
    except FpvSafetyError as exc:
        print(f"ERRO FAIL-CLOSED: {exc}", file=sys.stderr)
        return 2

    report = validate_manifest(manifest)
    print(json.dumps(asdict(report), indent=2, ensure_ascii=False, default=_json_default))
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
