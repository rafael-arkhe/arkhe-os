"""Suíte consumidora fail-closed para ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json`
(executado por `.github/workflows/contracts-guard.yml`), garantindo:
- cobertura bijetiva dos 5 domínios H01–H05 aos respectivos perfis metrológicos e mensurandos;
- rastreabilidade SI/ISO-IEC 17025, orçamento de incerteza expandida GUM (JCGM 100) e condições
  ambientais registradas;
- janela temporal estrita de calibração (`calibration_valid_until_utc > calibrated_at_utc`) e
  rejeição fail-closed em calibração vencida (`FAIL_CLOSED_REJECT`);
- proibição de autoverificação (`executor_entity_id != metrology_certifier_entity_id`) e bloqueio
  de `AACA` como certificador metrológico;
- travas imutáveis de Fase 0 (`IMPLEMENTATION=NOT_AUTHORIZED`, `PHYSICAL_TESTS=NOT_AUTHORIZED`,
  `INDUSTRIAL_VALIDATION=NOT_ESTABLISHED`, `FREEZE=NOT_AUTHORIZED`, `authority_eligible=false`).
"""

from __future__ import annotations

import copy
import json
import re
import sys
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

try:
    from jsonschema import Draft202012Validator, FormatChecker
except ImportError:  # pragma: no cover - fallback stdlib quando jsonschema não está instalado
    Draft202012Validator = None  # type: ignore[assignment]
    FormatChecker = None  # type: ignore[assignment]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json")
DOMAINS_SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json")
METROLOGY_HSE_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json"
)

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
)

BLOCKED_LITERATURE_CLASSES: tuple[str, ...] = (
    "SCOPUS_SYSTEMATIC_REVIEW",
    "BIM_MQTT_TELEMETRY",
    "CRYOGENIC_CRYSTAL_36K",
    "ACADEMIC_SEMG_PROTOTYPE",
    "SIMULATOR_DSE_AIG",
    "SENSORS_2026",
    "MOHSIN_2026",
    "NENCIU_2026",
    "CHOI_2025",
    "YAN_2026",
    "PIETRALUNGA_2026",
    "SUN_2025",
    "ZHAO_2025",
    "MINGOTTI_2025",
    "SEDLAKOVA_2026",
    "AGORA_2026",
    "SENSORS_2027",
)
QUALIFIED_EMPIRICAL_CLASSES: tuple[str, ...] = (
    "ACCREDITED_PHYSICAL_MEASUREMENT",
    "INDEPENDENT_METROLOGY_REPORT",
    "PILOT_LOT_QUALIFICATION_DATA",
    "INDUSTRIAL_PRODUCTION_VALIDATION_DATA",
)
H4_PLUS_STATES: tuple[str, ...] = (
    "H4_INDEPENDENT_METROLOGY",
    "H5_PILOT_QUALIFICATION",
    "H6_INDUSTRIALLY_VALIDATED",
)

DOMAIN_VALID_FIXTURES: dict[str, tuple[str, str, str, int]] = {
    "H01": (
        "H01_COMPUTING_METROLOGY_PROFILE",
        "TIMING_JITTER_PS",
        "ps",
        365,
    ),
    "H02": (
        "H02_BATTERY_ENERGY_STORAGE_PROFILE",
        "CELL_VOLTAGE_CURRENT_CAPACITY",
        "V",
        180,
    ),
    "H03": (
        "H03_PHOTOVOLTAICS_SOLAR_PROFILE",
        "SPECTRAL_IRRADIANCE_AM15G",
        "W/m^2",
        180,
    ),
    "H04": (
        "H04_ELECTRONIC_SYSTEMS_PROFILE",
        "POWER_ELECTRONICS_DC_AC_RMS",
        "V_rms",
        365,
    ),
    "H05": (
        "H05_MATERIALS_MANUFACTURING_PROFILE",
        "DIMENSIONAL_CMM_PROFILOMETRY_M",
        "m",
        365,
    ),
}

NEW_EXTRAPOLATION_RISK_CLASSES: tuple[tuple[str, str, str], ...] = (
    ("UNILATERAL_SNR_OR_INSUFFICIENT_INFO_SUPPORT", "H01", "H3_LAB_PROTOTYPE"),
    ("INDICATIVE_EV_SECOND_LIFE_OR_WEEE_TRIAGE", "H02", "H3_LAB_PROTOTYPE"),
    ("SURFACE_SOIL_SPECTROMETRY_IOT_DRIFT", "H04", "H3_LAB_PROTOTYPE"),
    ("UNENCAPSULATED_MXENE_BENCH_DRIFT", "H05", "H3_LAB_PROTOTYPE"),
    ("SATURATED_8BIT_OPEN_RESERVOIR_ELECTROKINETIC_BENCH", "H04", "H3_LAB_PROTOTYPE"),
    ("IDEAL_RAYTRACING_OR_ISC_ONLY_PV_PROTOTYPE", "H03", "H3_LAB_PROTOTYPE"),
    ("SYNTHETIC_PNL_FASTICA_WITHOUT_LEO_HIL", "H04", "H2_COMPUTATIONAL_SIMULATION"),
    ("SYNTHETIC_LOSS_BENCH_MODBUS_GATEWAY_WITHOUT_EMC_AUTH", "H04", "H3_LAB_PROTOTYPE"),
    ("MV_CABLE_SPLICE_BENCH_ONLY_WITHOUT_FIELD_QUALIFICATION", "H04", "H3_LAB_PROTOTYPE"),
    ("ADVANCED_PACKAGING_SIM_OR_BENCH_WITHOUT_THERMAL_RELIABILITY_QUAL", "H01", "H3_LAB_PROTOTYPE"),
    ("NEXTGEN_BATTERY_COIN_CELL_WITHOUT_CALORIMETRY_AND_SAFETY_QUAL", "H02", "H3_LAB_PROTOTYPE"),
    (
        "SIC_GAN_IGBT_800VDC_SIM_OR_BENCH_WITHOUT_HIPOT_AND_SWITCHING_QUAL",
        "H04",
        "H3_LAB_PROTOTYPE",
    ),
    ("SPACE_RADHARD_TVAC_SIM_OR_AMBIENT_BENCH_WITHOUT_BEAM_TVAC_QUAL", "H01", "H3_LAB_PROTOTYPE"),
    (
        "RTL_LINTED_OR_SIMULATED_WITHOUT_SYNTHESIS_TIMING_AND_POST_SILICON_QUAL",
        "H01",
        "H2_COMPUTATIONAL_SIMULATION",
    ),
    ("ESP32_S31_BENCH_PROTOTYPE_WITHOUT_ACCREDITED_QUAL", "H04", "H3_LAB_PROTOTYPE"),
)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    if not re.match(
        r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
        r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z$",
        value,
    ):
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None


def _load_schema(repo_root: Path = REPO_ROOT) -> dict[str, Any]:
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")
    return json.loads(schema_path.read_text(encoding="utf-8"))


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Garante recursivamente que todos os objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "contains", "x-arkhe-contract", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _validate_record(schema: dict[str, Any], record: dict[str, Any]) -> list[str]:
    errors: list[str] = []

    if Draft202012Validator is not None:
        validator = Draft202012Validator(schema, format_checker=FormatChecker())
        for err in validator.iter_errors(record):
            path = ".".join(str(p) for p in err.absolute_path) or "$"
            errors.append(f"{path}: {err.message}")
    else:
        # Fallback stdlib mínimo para verificações estruturais essenciais.
        for req in schema.get("required", []):
            if req not in record:
                errors.append(f"$: campo obrigatório ausente: {req}")
        for key in record:
            if key not in schema.get("properties", {}):
                errors.append(f"$: campo adicional proibido: {key}")
        for const_key in (
            "schema_version",
            "contract_id",
            "IMPLEMENTATION",
            "PHYSICAL_TESTS",
            "INDUSTRIAL_VALIDATION",
            "FREEZE",
            "authority_eligible",
            "self_verification_allowed",
            "expired_calibration_action",
        ):
            expected = schema["properties"][const_key]["const"]
            if record.get(const_key) != expected:
                errors.append(f"$.{const_key}: divergente de const {expected!r}")
        dom = record.get("domain_id")
        if dom not in DOMAIN_VALID_FIXTURES:
            errors.append(f"$.domain_id: domínio inválido {dom!r}")
        else:
            exp_prof, _, _, max_days = DOMAIN_VALID_FIXTURES[dom]
            if record.get("domain_profile_id") != exp_prof:
                errors.append(
                    f"$.domain_profile_id: esperado {exp_prof!r} para {dom}, "
                    f"obtido {record.get('domain_profile_id')!r}"
                )
            cw = record.get("calibration_window", {})
            if cw.get("max_calibration_interval_days", 9999) > max_days:
                errors.append(
                    f"$.calibration_window.max_calibration_interval_days excede {max_days}"
                )
            allowed_measurands = set(
                schema["x-arkhe-contract"]["domain_profile_catalog"][dom][
                    "mandatory_measurand_classes"
                ]
            )
            for idx, m in enumerate(record.get("measurand_profiles", [])):
                if m.get("measurand_class") not in allowed_measurands:
                    errors.append(
                        f"$.measurand_profiles[{idx}].measurand_class inválido para {dom}"
                    )
        ma = record.get("metrology_authority", {})
        if re.search(
            r"(^|[^A-Za-z0-9])[Aa][Aa][Cc][Aa]($|[^A-Za-z0-9])",
            str(ma.get("metrology_certifier_entity_id", "")),
        ):
            errors.append("$.metrology_authority.metrology_certifier_entity_id proíbe AACA")
        if ma.get("aaca_may_certify_metrology") is not False:
            errors.append("$.metrology_authority.aaca_may_certify_metrology deve ser false")
        blocked_classes = {
            item["classification"]
            for item in schema["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]
        } | {
            item["classification"]
            for item in schema["x-arkhe-contract"]["literature_evidence_locks"]["blocked_for_h4_h6"]
        }
        ev_cls = record.get("evidence_classification")
        target_state = record.get("target_maturity_state")
        if ev_cls in blocked_classes:
            if record.get("h4_plus_eligible") is not False:
                errors.append("$.h4_plus_eligible deve ser false para classe bloqueada")
            if target_state in H4_PLUS_STATES:
                errors.append(
                    f"$.target_maturity_state: classe bloqueada {ev_cls!r} não pode promover para {target_state!r}"
                )
            if ev_cls in {"SCOPUS_SYSTEMATIC_REVIEW", "MINGOTTI_2025"} and target_state in {
                "H2_COMPUTATIONAL_SIMULATION",
                "H3_LAB_PROTOTYPE",
            }:
                errors.append(
                    f"$.target_maturity_state: {ev_cls!r} não pode promover para {target_state!r}"
                )
            if (
                ev_cls
                in {
                    "SIMULATOR_DSE_AIG",
                    "SYNTHETIC_PNL_FASTICA_WITHOUT_LEO_HIL",
                    "RTL_LINTED_OR_SIMULATED_WITHOUT_SYNTHESIS_TIMING_AND_POST_SILICON_QUAL",
                }
                and target_state == "H3_LAB_PROTOTYPE"
            ):
                errors.append(
                    f"$.target_maturity_state: {ev_cls!r} não pode promover para H3_LAB_PROTOTYPE"
                )
        if target_state in H4_PLUS_STATES and record.get("h4_plus_eligible") is not True:
            errors.append("$.h4_plus_eligible deve ser true para promoção H4–H6")
        dmc = record.get("domain_metrology_controls", {})
        if dmc.get("data_accepted_proves_model_validated") is not False:
            errors.append(
                "$.domain_metrology_controls.data_accepted_proves_model_validated deve ser false"
            )
        if dom in DOMAIN_VALID_FIXTURES:
            mandatory_ctrls = schema["x-arkhe-contract"]["domain_profile_catalog"][dom][
                "mandatory_domain_controls"
            ]
            for ctrl in mandatory_ctrls:
                if dmc.get(ctrl) is not True:
                    errors.append(
                        f"$.domain_metrology_controls.{ctrl} deve ser true para domínio {dom}"
                    )
        mvt = record.get("mandatory_verification_tracks", [])
        if isinstance(mvt, list) and len(mvt) != len(set(mvt)):
            errors.append(
                "$.mandatory_verification_tracks: itens duplicados proibidos (uniqueItems: true)"
            )

    # Invariantes cross-field obrigatórios (sempre executados em modo fail-closed)
    cw = record.get("calibration_window", {})
    cal_at = _parse_strict_rfc3339_utc(cw.get("calibrated_at_utc", ""))
    cal_until = _parse_strict_rfc3339_utc(cw.get("calibration_valid_until_utc", ""))
    rec_at = _parse_strict_rfc3339_utc(record.get("recorded_at_utc", ""))
    if cal_at is None:
        errors.append("$.calibration_window.calibrated_at_utc: RFC 3339 UTC estrito inválido")
    if cal_until is None:
        errors.append(
            "$.calibration_window.calibration_valid_until_utc: RFC 3339 UTC estrito inválido"
        )
    if rec_at is None:
        errors.append("$.recorded_at_utc: RFC 3339 UTC estrito inválido")
    if cal_at is not None and cal_until is not None and cal_until <= cal_at:
        errors.append(
            "$.calibration_window: calibration_valid_until_utc deve ser posterior a calibrated_at_utc"
        )
    if (
        isinstance(cw.get("observed_interval_days"), int)
        and isinstance(cw.get("max_calibration_interval_days"), int)
        and cw["observed_interval_days"] > cw["max_calibration_interval_days"]
    ):
        errors.append(
            "$.calibration_window: observed_interval_days excede max_calibration_interval_days"
        )

    ma = record.get("metrology_authority", {})
    if ma.get("executor_entity_id") == ma.get("metrology_certifier_entity_id"):
        errors.append(
            "$.metrology_authority: autoverificação proibida "
            "(executor_entity_id == metrology_certifier_entity_id)"
        )

    ub = record.get("uncertainty_budget", {})
    if (
        isinstance(ub.get("expanded_uncertainty_percent"), (int, float))
        and isinstance(ub.get("max_relative_uncertainty_percent"), (int, float))
        and ub["expanded_uncertainty_percent"] > ub["max_relative_uncertainty_percent"]
    ):
        errors.append(
            "$.uncertainty_budget: expanded_uncertainty_percent excede "
            "max_relative_uncertainty_percent"
        )

    for idx, mp in enumerate(record.get("measurand_profiles", [])):
        if (
            isinstance(mp.get("measurement_range_min"), (int, float))
            and isinstance(mp.get("measurement_range_max"), (int, float))
            and mp["measurement_range_min"] >= mp["measurement_range_max"]
        ):
            errors.append(
                f"$.measurand_profiles[{idx}]: measurement_range_min deve ser menor que max"
            )

    return errors


def _make_valid_record(domain_id: str = "H01") -> dict[str, Any]:
    profile_id, measurand_class, si_unit, max_days = DOMAIN_VALID_FIXTURES[domain_id]
    return {
        "schema_version": "arkhe.hardware.calibration_domain_profiles.v0.1",
        "contract_id": "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1",
        "profile_record_id": f"hcdp-{domain_id.lower()}-2026-001",
        "domain_id": domain_id,
        "domain_profile_id": profile_id,
        "target_maturity_state": "H4_INDEPENDENT_METROLOGY",
        "evidence_classification": "INDEPENDENT_METROLOGY_REPORT",
        "h4_plus_eligible": True,
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
        "FREEZE": "NOT_AUTHORIZED",
        "authority_eligible": False,
        "self_verification_allowed": False,
        "expired_calibration_action": "FAIL_CLOSED_REJECT",
        "mandatory_verification_tracks": [
            "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
            "VT06_INDEPENDENT_ACCREDITED_METROLOGY",
        ],
        "measurand_profiles": [
            {
                "measurand_class": measurand_class,
                "si_unit": si_unit,
                "reference_standard_id": "NMI-INMETRO-SI-STD-001",
                "traceability_chain_ref": "BIPM-CIPM-MRA -> INMETRO -> LAB-ISO17025-42",
                "measurement_range_min": 0.0,
                "measurement_range_max": 100.0,
                "si_traceable": True,
            }
        ],
        "uncertainty_budget": {
            "methodology": "GUM_JCGM_100",
            "expanded_uncertainty_percent": 0.25,
            "max_relative_uncertainty_percent": 0.5,
            "coverage_factor_k": 2.0,
            "confidence_level_percent": 95.45,
            "type_a_evaluated": True,
            "type_b_evaluated": True,
        },
        "calibration_window": {
            "calibration_certificate_id": f"CERT-ISO17025-{domain_id}-2026-01",
            "calibrated_at_utc": "2026-01-15T10:00:00Z",
            "calibration_valid_until_utc": "2026-07-14T10:00:00Z",
            "max_calibration_interval_days": max_days,
            "observed_interval_days": 180,
        },
        "environmental_conditions": {
            "ambient_temperature_c": 23.0,
            "relative_humidity_percent": 45.0,
            "barometric_pressure_kpa": 101.325,
            "environment_logged": True,
        },
        "metrology_authority": {
            "executor_entity_id": "arkhe-hw-lab-executor-01",
            "metrology_certifier_authority_type": "ISO_IEC_17025_ACCREDITED_LAB",
            "metrology_certifier_entity_id": "inmetro-accredited-lab-77",
            "aaca_may_certify_metrology": False,
            "disjoint_certifier_rule": "executor_entity_id != metrology_certifier_entity_id",
        },
        "drift_control_policy": {
            "max_allowed_drift_percent": 0.1,
            "drift_breach_action": "FAIL_CLOSED_REJECT",
            "silent_drift_compensation_allowed": False,
        },
        "domain_metrology_controls": {
            "marginalized_info_gating_enforced": True,
            "data_accepted_proves_model_validated": False,
            "clock_synchronization_verified": True,
            "saturation_detection_enabled": True,
            "discard_rate_by_time_window_logged": True,
            "discard_rate_window_seconds": 60,
            "discard_rate_percent": 1.25,
            "cell_safety_qualification_from_indicative_triage_blocked": True,
            "cross_sensitivity_compensation_logged": True,
            "local_lab_calibration_verified": True,
            "encapsulation_rh_oxidation_thermal_logged": True,
            "final_ph_conductivity_and_replicates_logged": True,
            "full_iv_curve_mpp_pce_verified": True,
            "thermal_uv_cycling_and_tir_dichroic_modeled": True,
            "dynamic_leo_hil_and_hyperparameter_consistency_verified": True,
            "multi_slave_noisy_rs485_field_verified": True,
            "emc_esd_and_crypto_auth_verified": True,
            "localized_splice_vs_global_tan_delta_separated": True,
            "vlf_vs_50hz_dac_pd_attenuation_and_compound_stress_logged": True,
            "mv_cable_splice_field_qualification_verified": True,
            "packaging_thermal_cycling_warpage_and_interconnect_reliability_verified": True,
            "nextgen_battery_full_cell_calorimetry_and_abuse_safety_verified": True,
            "sic_gan_igbt_800vdc_hipot_switching_and_htrb_verified": True,
            "space_radhard_tid_see_and_tvac_cycling_verified": True,
            "rtl_synthesis_timing_and_post_silicon_verified": True,
        },
        "artifact_digest": "sha256:" + "a" * 64,
        "recorded_at_utc": "2026-02-01T12:00:00Z",
        "immutable_contract_refs": {
            "domains_maturity_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
            ),
            "metrology_hse_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json"
            ),
            "provenance_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
            ),
            "hw_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json",
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def test_schema_metadata_and_draft_2020_12_validity() -> None:
    schema = _load_schema()
    _require(
        schema["$schema"] == EXPECTED_DRAFT,
        'Falha de asserção de contrato: schema["$schema"] == EXPECTED_DRAFT',
    )
    _require(
        schema["$id"] == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: schema["$id"] == EXPECTED_SCHEMA_ID',
    )
    _require(
        schema["additionalProperties"] is False,
        'Falha de asserção de contrato: schema["additionalProperties"] is False',
    )
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)

    domains_schema = json.loads((REPO_ROOT / DOMAINS_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    _require(
        set(schema["x-arkhe-contract"]["domain_profile_catalog"].keys())
        == set(domains_schema["x-arkhe-contract"]["domains"].keys()),
        'Falha de asserção de contrato: set(schema["x-arkhe-contract"]["domain_profile_catalog"].keys()) == set( domains_schema["x-arkhe-...',
    )
    _require(
        schema["$defs"]["DomainMetrologyControls"]["additionalProperties"] is False,
        'Falha de asserção de contrato: schema["$defs"]["DomainMetrologyControls"]["additionalProperties"] is False',
    )

    blocked_locks = schema["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    _require(
        tuple(item["classification"] for item in blocked_locks)
        == tuple(cls for cls, _, _ in NEW_EXTRAPOLATION_RISK_CLASSES),
        'Falha de asserção de contrato: tuple(item["classification"] for item in blocked_locks) == tuple( cls for cls, _, _ in NEW_EXTRAP...',
    )
    _require(
        all(item["h4_plus_eligible"] is False for item in blocked_locks),
        'Falha de asserção de contrato: all(item["h4_plus_eligible"] is False for item in blocked_locks)',
    )
    _require(
        all(item["max_maturity_state"] not in H4_PLUS_STATES for item in blocked_locks),
        'Falha de asserção de contrato: all(item["max_maturity_state"] not in H4_PLUS_STATES for item in blocked_locks)',
    )


@pytest.mark.parametrize("domain_id", ["H01", "H02", "H03", "H04", "H05"])
def test_valid_records_pass_for_all_domains_h01_to_h05(domain_id: str) -> None:
    schema = _load_schema()
    record = _make_valid_record(domain_id)
    _require(
        _validate_record(schema, record) == [],
        "Falha de asserção de contrato: _validate_record(schema, record) == []",
    )


def test_domain_to_profile_mismatch_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H02")
    record["domain_profile_id"] = "H01_COMPUTING_METROLOGY_PROFILE"
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_cross_domain_measurand_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H03")
    record["measurand_profiles"][0]["measurand_class"] = "TIMING_JITTER_PS"
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_h02_interval_above_180_days_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H02")
    record["calibration_window"]["max_calibration_interval_days"] = 365
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_expired_or_inverted_calibration_window_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["calibration_window"]["calibration_valid_until_utc"] = "2026-01-15T10:00:00Z"
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_invalid_calendar_rfc3339_timestamp_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["recorded_at_utc"] = "2026-02-30T12:00:00Z"
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_self_verification_and_aaca_certifier_fail_closed() -> None:
    schema = _load_schema()

    self_ver = _make_valid_record("H04")
    self_ver["metrology_authority"]["metrology_certifier_entity_id"] = self_ver[
        "metrology_authority"
    ]["executor_entity_id"]
    _require(
        _validate_record(schema, self_ver),
        "Falha de asserção de contrato: _validate_record(schema, self_ver)",
    )

    aaca_cert = _make_valid_record("H04")
    aaca_cert["metrology_authority"]["metrology_certifier_entity_id"] = "arkhe-AACA-certifier"
    _require(
        _validate_record(schema, aaca_cert),
        "Falha de asserção de contrato: _validate_record(schema, aaca_cert)",
    )


def test_uncertainty_budget_exceeded_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H05")
    record["uncertainty_budget"]["expanded_uncertainty_percent"] = 0.75
    record["uncertainty_budget"]["max_relative_uncertainty_percent"] = 0.5
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("INDUSTRIAL_VALIDATION", "ESTABLISHED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
        ("self_verification_allowed", True),
        ("expired_calibration_action", "WARN_ONLY"),
    ],
)
def test_phase0_locks_and_fail_closed_consts_cannot_be_weakened(field: str, bad_value: Any) -> None:
    schema = _load_schema()
    record = copy.deepcopy(_make_valid_record("H01"))
    record[field] = bad_value
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_unknown_additional_property_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["unexpected_override"] = True
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


@pytest.mark.parametrize(
    ("risk_class", "domain_id", "max_allowed_state"),
    NEW_EXTRAPOLATION_RISK_CLASSES,
)
def test_extrapolation_risk_classes_rejected_for_h4_to_h6_promotion(
    risk_class: str,
    domain_id: str,
    max_allowed_state: str,
) -> None:
    """Prova fail-closed que cada uma das 9 classes de risco é rejeitada para H4–H6."""
    schema = _load_schema()

    for target_state in H4_PLUS_STATES:
        for eligible_flag in (True, False):
            promoted = copy.deepcopy(_make_valid_record(domain_id))
            promoted["evidence_classification"] = risk_class
            promoted["target_maturity_state"] = target_state
            promoted["h4_plus_eligible"] = eligible_flag
            _require(
                _validate_record(schema, promoted),
                f"{risk_class} não deveria ser aceito para {target_state} "
                f"(h4_plus_eligible={eligible_flag})",
            )

    bad_eligible = copy.deepcopy(_make_valid_record(domain_id))
    bad_eligible["evidence_classification"] = risk_class
    bad_eligible["target_maturity_state"] = max_allowed_state
    bad_eligible["h4_plus_eligible"] = True
    _require(
        _validate_record(schema, bad_eligible),
        f"{risk_class} com h4_plus_eligible=True deveria falhar fechado mesmo em {max_allowed_state}",
    )

    if max_allowed_state == "H2_COMPUTATIONAL_SIMULATION":
        bad_h3 = copy.deepcopy(_make_valid_record(domain_id))
        bad_h3["evidence_classification"] = risk_class
        bad_h3["target_maturity_state"] = "H3_LAB_PROTOTYPE"
        bad_h3["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, bad_h3),
            f"{risk_class} não deveria promover para H3_LAB_PROTOTYPE",
        )

    allowed = copy.deepcopy(_make_valid_record(domain_id))
    allowed["evidence_classification"] = risk_class
    allowed["target_maturity_state"] = max_allowed_state
    allowed["h4_plus_eligible"] = False
    _require(
        _validate_record(schema, allowed) == [],
        "Falha de asserção de contrato: _validate_record(schema, allowed) == []",
    )


@pytest.mark.parametrize(
    ("domain_id", "control_field", "bad_value"),
    [
        ("H01", "discard_rate_by_time_window_logged", False),
        ("H01", "saturation_detection_enabled", False),
        ("H01", "clock_synchronization_verified", False),
        ("H01", "marginalized_info_gating_enforced", False),
        ("H01", "data_accepted_proves_model_validated", True),
        ("H01", "packaging_thermal_cycling_warpage_and_interconnect_reliability_verified", False),
        ("H01", "space_radhard_tid_see_and_tvac_cycling_verified", False),
        ("H01", "rtl_synthesis_timing_and_post_silicon_verified", False),
        ("H02", "cell_safety_qualification_from_indicative_triage_blocked", False),
        ("H02", "nextgen_battery_full_cell_calorimetry_and_abuse_safety_verified", False),
        ("H03", "full_iv_curve_mpp_pce_verified", False),
        ("H03", "thermal_uv_cycling_and_tir_dichroic_modeled", False),
        ("H04", "discard_rate_by_time_window_logged", False),
        ("H04", "saturation_detection_enabled", False),
        ("H04", "cross_sensitivity_compensation_logged", False),
        ("H04", "local_lab_calibration_verified", False),
        ("H04", "encapsulation_rh_oxidation_thermal_logged", False),
        ("H04", "final_ph_conductivity_and_replicates_logged", False),
        ("H04", "dynamic_leo_hil_and_hyperparameter_consistency_verified", False),
        ("H04", "multi_slave_noisy_rs485_field_verified", False),
        ("H04", "emc_esd_and_crypto_auth_verified", False),
        ("H04", "localized_splice_vs_global_tan_delta_separated", False),
        ("H04", "vlf_vs_50hz_dac_pd_attenuation_and_compound_stress_logged", False),
        ("H04", "mv_cable_splice_field_qualification_verified", False),
        ("H04", "sic_gan_igbt_800vdc_hipot_switching_and_htrb_verified", False),
        ("H04", "space_radhard_tid_see_and_tvac_cycling_verified", False),
        ("H04", "rtl_synthesis_timing_and_post_silicon_verified", False),
        ("H05", "cell_safety_qualification_from_indicative_triage_blocked", False),
        ("H05", "encapsulation_rh_oxidation_thermal_logged", False),
        ("H05", "packaging_thermal_cycling_warpage_and_interconnect_reliability_verified", False),
        ("H05", "space_radhard_tid_see_and_tvac_cycling_verified", False),
    ],
)
def test_mandatory_domain_metrology_controls_fail_closed(
    domain_id: str,
    control_field: str,
    bad_value: Any,
) -> None:
    """Prova que taxa de descarte, detecção de saturação, MPP completo e controles por domínio são exigidos."""
    schema = _load_schema()
    record = copy.deepcopy(_make_valid_record(domain_id))
    record["domain_metrology_controls"][control_field] = bad_value
    _require(
        _validate_record(schema, record),
        f"Domínio {domain_id} deveria falhar fechado quando {control_field}={bad_value!r}",
    )


def test_schema_missing_and_closed_objects_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_schema(tmp_path)

    schema = _load_schema()
    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    _require(closed_errors == [], f"Objetos estruturais abertos encontrados: {closed_errors}")


def test_literature_evidence_locks_metadata_and_fail_closed_enforcement() -> None:
    """Migrado do monólito: valida travas de literatura (HCDP-I11) bloqueando promoção para H4–H6."""
    schema = _load_schema()
    locks = schema["x-arkhe-contract"]["literature_evidence_locks"]

    blocked_entries = locks["blocked_for_h4_h6"]
    _require(
        len(blocked_entries) == 17, "Falha de asserção de contrato: len(blocked_entries) == 17"
    )
    _require(
        tuple(item["classification"] for item in blocked_entries) == BLOCKED_LITERATURE_CLASSES,
        'Falha de asserção de contrato: tuple(item["classification"] for item in blocked_entries) == BLOCKED_LITERATURE_CLASSES',
    )
    _require(
        all(item["h4_plus_eligible"] is False for item in blocked_entries),
        'Falha de asserção de contrato: all(item["h4_plus_eligible"] is False for item in blocked_entries)',
    )
    _require(
        all(item["max_maturity_state"] not in H4_PLUS_STATES for item in blocked_entries),
        'Falha de asserção de contrato: all(item["max_maturity_state"] not in H4_PLUS_STATES for item in blocked_entries)',
    )
    _require(
        tuple(locks["qualified_empirical_classes"]) == QUALIFIED_EMPIRICAL_CLASSES,
        'Falha de asserção de contrato: tuple(locks["qualified_empirical_classes"]) == QUALIFIED_EMPIRICAL_CLASSES',
    )

    # Classes de literatura/protótipo/simulador aceitas apenas abaixo de H4 (H0–H3)
    literature_allowed = [
        ("SCOPUS_SYSTEMATIC_REVIEW", "H1_THEORETICAL_MODEL"),
        ("BIM_MQTT_TELEMETRY", "H3_LAB_PROTOTYPE"),
        ("CRYOGENIC_CRYSTAL_36K", "H3_LAB_PROTOTYPE"),
        ("ACADEMIC_SEMG_PROTOTYPE", "H3_LAB_PROTOTYPE"),
        ("SIMULATOR_DSE_AIG", "H2_COMPUTATIONAL_SIMULATION"),
        ("SENSORS_2026", "H3_LAB_PROTOTYPE"),
        ("MOHSIN_2026", "H3_LAB_PROTOTYPE"),
        ("NENCIU_2026", "H3_LAB_PROTOTYPE"),
        ("CHOI_2025", "H3_LAB_PROTOTYPE"),
        ("YAN_2026", "H3_LAB_PROTOTYPE"),
        ("PIETRALUNGA_2026", "H3_LAB_PROTOTYPE"),
        ("SUN_2025", "H3_LAB_PROTOTYPE"),
        ("ZHAO_2025", "H3_LAB_PROTOTYPE"),
        ("MINGOTTI_2025", "H1_THEORETICAL_MODEL"),
        ("SEDLAKOVA_2026", "H3_LAB_PROTOTYPE"),
        ("AGORA_2026", "H3_LAB_PROTOTYPE"),
        ("SENSORS_2027", "H3_LAB_PROTOTYPE"),
    ]
    for classification, target_state in literature_allowed:
        rec = _make_valid_record("H01")
        rec["evidence_classification"] = classification
        rec["target_maturity_state"] = target_state
        rec["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, rec) == [],
            f"Registro não-H4+ ({classification} -> {target_state}) deveria ser aceito",
        )

    # Classes empíricas qualificadas aceitas em H4–H6 com h4_plus_eligible=True
    for emp_class in QUALIFIED_EMPIRICAL_CLASSES:
        rec = _make_valid_record("H02")
        rec["evidence_classification"] = emp_class
        rec["target_maturity_state"] = "H4_INDEPENDENT_METROLOGY"
        rec["h4_plus_eligible"] = True
        _require(
            _validate_record(schema, rec) == [],
            f"Registro empírico qualificado {emp_class} em H4 deveria ser aceito",
        )

    # Todas as 14 classes de literatura bloqueadas para H4–H6 (com h4_plus_eligible True ou False)
    for blocked_class in BLOCKED_LITERATURE_CLASSES:
        for h4_plus_state in H4_PLUS_STATES:
            for eligible_flag in (True, False):
                bad_rec = _make_valid_record("H01")
                bad_rec["evidence_classification"] = blocked_class
                bad_rec["target_maturity_state"] = h4_plus_state
                bad_rec["h4_plus_eligible"] = eligible_flag
                _require(
                    _validate_record(schema, bad_rec),
                    f"FAIL_CLOSED: {blocked_class} -> {h4_plus_state} "
                    f"(h4_plus_eligible={eligible_flag}) deveria ser rejeitado",
                )

    # Scopus e simulador DSE/AIG tampouco podem promover para H3_LAB_PROTOTYPE
    for non_physical_class in ("SCOPUS_SYSTEMATIC_REVIEW", "SIMULATOR_DSE_AIG"):
        bad_h3 = _make_valid_record("H01")
        bad_h3["evidence_classification"] = non_physical_class
        bad_h3["target_maturity_state"] = "H3_LAB_PROTOTYPE"
        bad_h3["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, bad_h3),
            f"FAIL_CLOSED: {non_physical_class} não pode promover para H3_LAB_PROTOTYPE",
        )

    # Scopus não pode promover para H2_COMPUTATIONAL_SIMULATION
    bad_scopus_h2 = _make_valid_record("H01")
    bad_scopus_h2["evidence_classification"] = "SCOPUS_SYSTEMATIC_REVIEW"
    bad_scopus_h2["target_maturity_state"] = "H2_COMPUTATIONAL_SIMULATION"
    bad_scopus_h2["h4_plus_eligible"] = False
    _require(
        _validate_record(schema, bad_scopus_h2),
        "FAIL_CLOSED: SCOPUS_SYSTEMATIC_REVIEW não pode promover para H2_COMPUTATIONAL_SIMULATION",
    )

    # dependentRequired/required: declarar evidence_classification sem target_maturity_state/h4_plus_eligible falha
    partial_lit = _make_valid_record("H01")
    partial_lit["evidence_classification"] = "SCOPUS_SYSTEMATIC_REVIEW"
    partial_lit.pop("target_maturity_state", None)
    partial_lit.pop("h4_plus_eligible", None)
    _require(
        _validate_record(schema, partial_lit),
        "FAIL_CLOSED: evidence_classification isolado sem target_maturity_state/h4_plus_eligible",
    )


@pytest.mark.parametrize("blocked_class", BLOCKED_LITERATURE_CLASSES)
@pytest.mark.parametrize("h4_plus_state", H4_PLUS_STATES)
def test_all_14_blocked_literature_categories_block_h4_h6_promotion(
    blocked_class: str,
    h4_plus_state: str,
) -> None:
    """Verifica que todas as 14 categorias de literatura bloqueiam promoção H4–H6 (fail-closed)."""
    schema = _load_schema()
    _require(
        len(BLOCKED_LITERATURE_CLASSES) == 17,
        "Falha de asserção de contrato: len(BLOCKED_LITERATURE_CLASSES) == 17",
    )

    promoted_true = _make_valid_record("H01")
    promoted_true["target_maturity_state"] = h4_plus_state
    promoted_true["evidence_classification"] = blocked_class
    promoted_true["h4_plus_eligible"] = True
    _require(
        _validate_record(schema, promoted_true),
        f"{blocked_class} promovido para {h4_plus_state} com h4_plus_eligible=True "
        "deveria ser rejeitado fail-closed!",
    )

    promoted_false = _make_valid_record("H01")
    promoted_false["target_maturity_state"] = h4_plus_state
    promoted_false["evidence_classification"] = blocked_class
    promoted_false["h4_plus_eligible"] = False
    _require(
        _validate_record(schema, promoted_false),
        f"{blocked_class} promovido para {h4_plus_state} com h4_plus_eligible=False "
        "deveria ser rejeitado fail-closed!",
    )


def test_fallback_unique_items_mandatory_verification_tracks_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercita explicitamente o ramo fallback stdlib para uniqueItems em mandatory_verification_tracks."""
    monkeypatch.setattr(sys.modules[__name__], "Draft202012Validator", None)
    schema = _load_schema()

    valid = _make_valid_record("H01")
    _require(
        _validate_record(schema, valid) == [],
        "Falha de asserção de contrato: _validate_record(schema, valid) == []",
    )

    dup_tracks = _make_valid_record("H01")
    dup_tracks["mandatory_verification_tracks"] = [
        "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
        "VT02_DIMENSIONAL_AND_PHYSICAL_CONSISTENCY",
    ]
    errors = _validate_record(schema, dup_tracks)
    _require(
        any(
            "$.mandatory_verification_tracks" in err and "uniqueItems: true" in err
            for err in errors
        ),
        f"FAIL_CLOSED: fallback deveria rejeitar trilhas duplicadas; erros={errors}",
    )


def test_rejects_zhao_2025_and_mingotti_2025_h4_h6_promotion() -> None:
    """Rejeita fail-closed promoção H4–H6 para Zhao 2025, Mingotti 2025, suas classes de risco e paridade cruzada P6."""
    schema = _load_schema()
    metrology_hse_schema = json.loads(
        (REPO_ROOT / METROLOGY_HSE_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )

    phase_0 = schema["x-arkhe-contract"]["phase_0_locks"]
    _require(
        phase_0["IMPLEMENTATION"] == "NOT_AUTHORIZED",
        'Falha de asserção de contrato: phase_0["IMPLEMENTATION"] == "NOT_AUTHORIZED"',
    )
    _require(
        phase_0["PHYSICAL_TESTS"] == "NOT_AUTHORIZED",
        'Falha de asserção de contrato: phase_0["PHYSICAL_TESTS"] == "NOT_AUTHORIZED"',
    )
    _require(
        phase_0["INDUSTRIAL_VALIDATION"] == "NOT_ESTABLISHED",
        'Falha de asserção de contrato: phase_0["INDUSTRIAL_VALIDATION"] == "NOT_ESTABLISHED"',
    )
    _require(
        phase_0["FREEZE"] == "NOT_AUTHORIZED",
        'Falha de asserção de contrato: phase_0["FREEZE"] == "NOT_AUTHORIZED"',
    )
    _require(
        phase_0["authority_eligible"] is False,
        'Falha de asserção de contrato: phase_0["authority_eligible"] is False',
    )

    lit_by_cls = {
        item["classification"]: item
        for item in schema["x-arkhe-contract"]["literature_evidence_locks"]["blocked_for_h4_h6"]
    }
    _require(
        lit_by_cls["ZHAO_2025"]["max_maturity_state"] == "H3_LAB_PROTOTYPE",
        'Falha de asserção de contrato: lit_by_cls["ZHAO_2025"]["max_maturity_state"] == "H3_LAB_PROTOTYPE"',
    )
    _require(
        lit_by_cls["ZHAO_2025"]["h4_plus_eligible"] is False,
        'Falha de asserção de contrato: lit_by_cls["ZHAO_2025"]["h4_plus_eligible"] is False',
    )
    _require(
        lit_by_cls["MINGOTTI_2025"]["max_maturity_state"] == "H1_THEORETICAL_MODEL",
        'Falha de asserção de contrato: lit_by_cls["MINGOTTI_2025"]["max_maturity_state"] == "H1_THEORETICAL_MODEL"',
    )
    _require(
        lit_by_cls["MINGOTTI_2025"]["h4_plus_eligible"] is False,
        'Falha de asserção de contrato: lit_by_cls["MINGOTTI_2025"]["h4_plus_eligible"] is False',
    )

    risk_by_cls = {
        item["classification"]: item
        for item in schema["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    }
    zhao_risk = risk_by_cls["SYNTHETIC_LOSS_BENCH_MODBUS_GATEWAY_WITHOUT_EMC_AUTH"]
    _require(
        zhao_risk["source_reference"] == "Zhao 2025 (Sensors 2025, 25(13), 3861)",
        'Falha de asserção de contrato: zhao_risk["source_reference"] == "Zhao 2025 (Sensors 2025, 25(13), 3861)"',
    )
    _require(
        zhao_risk["affected_domains"] == ["H04"],
        'Falha de asserção de contrato: zhao_risk["affected_domains"] == ["H04"]',
    )
    _require(
        zhao_risk["max_maturity_state"] == "H3_LAB_PROTOTYPE",
        'Falha de asserção de contrato: zhao_risk["max_maturity_state"] == "H3_LAB_PROTOTYPE"',
    )
    _require(
        zhao_risk["h4_plus_eligible"] is False,
        'Falha de asserção de contrato: zhao_risk["h4_plus_eligible"] is False',
    )
    _require(
        zhao_risk["required_controls"]
        == [
            "multi_slave_noisy_rs485_field_verified",
            "emc_esd_and_crypto_auth_verified",
        ],
        'Falha de asserção de contrato: zhao_risk["required_controls"] divergente',
    )

    _require(
        "ZHAO_2025_BENCH_WITHOUT_ACCREDITED_H04_METROLOGY" not in risk_by_cls,
        "Duplicata Zhao 2025 deveria ter sido removida na deduplicação",
    )
    _require(
        "ISOLATED_LAB_MV_CABLE_SPLICE_STANDARDS_REVIEW" not in risk_by_cls,
        "Duplicata Mingotti 2025 deveria ter sido removida na deduplicação",
    )

    mingotti_lock = risk_by_cls["MV_CABLE_SPLICE_BENCH_ONLY_WITHOUT_FIELD_QUALIFICATION"]
    _require(
        "Mingotti 2025" in mingotti_lock["source_reference"],
        'Falha de asserção de contrato: "Mingotti 2025" in mingotti_lock["source_reference"]',
    )
    _require(
        mingotti_lock["affected_domains"] == ["H04"],
        'Falha de asserção de contrato: mingotti_lock["affected_domains"] == ["H04"]',
    )
    _require(
        mingotti_lock["protocol_stage"] == "P6",
        'Falha de asserção de contrato: mingotti_lock["protocol_stage"] == "P6"',
    )
    _require(
        mingotti_lock["normative_standards"] == ["IEEE_STD_404_2022", "IEC_60502_4"],
        'Falha de asserção de contrato: mingotti_lock["normative_standards"] == ["IEEE_STD_404_2022", "IEC_60502_4"]',
    )
    _require(
        mingotti_lock["max_maturity_state"] == "H3_LAB_PROTOTYPE",
        'Falha de asserção de contrato: mingotti_lock["max_maturity_state"] == "H3_LAB_PROTOTYPE"',
    )
    _require(
        mingotti_lock["h4_plus_eligible"] is False,
        'Falha de asserção de contrato: mingotti_lock["h4_plus_eligible"] is False',
    )
    _require(
        mingotti_lock["required_controls"]
        == [
            "localized_splice_vs_global_tan_delta_separated",
            "vlf_vs_50hz_dac_pd_attenuation_and_compound_stress_logged",
            "mv_cable_splice_field_qualification_verified",
        ],
        'Falha de asserção de contrato: mingotti_lock["required_controls"] divergente',
    )

    # Consistência cruzada com ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json
    mirrored = metrology_hse_schema["x-arkhe-contract"]["p6_field_vs_bench_locks"][
        "mingotti_2025_mv_cable_splice"
    ]
    _require(
        mirrored["mirrored_literature_classification"] == "MINGOTTI_2025",
        'Falha de asserção de contrato: mirrored["mirrored_literature_classification"] == "MINGOTTI_2025"',
    )
    _require(
        mirrored["mirrored_extrapolation_risk_class"]
        == "MV_CABLE_SPLICE_BENCH_ONLY_WITHOUT_FIELD_QUALIFICATION",
        'Falha de asserção de contrato: mirrored["mirrored_extrapolation_risk_class"] divergente',
    )
    _require(
        mirrored["mirrored_domain_id"] == "H04",
        'Falha de asserção de contrato: mirrored["mirrored_domain_id"] == "H04"',
    )
    _require(
        mirrored["protocol_stage"] == mingotti_lock["protocol_stage"],
        'Falha de asserção de contrato: mirrored["protocol_stage"] == mingotti_lock["protocol_stage"]',
    )
    _require(
        mirrored["normative_standards"] == mingotti_lock["normative_standards"],
        'Falha de asserção de contrato: mirrored["normative_standards"] == mingotti_lock["normative_standards"]',
    )
    _require(
        mirrored["mirrored_from_contract_id"] == EXPECTED_SCHEMA_ID,
        'Falha de asserção de contrato: mirrored["mirrored_from_contract_id"] == EXPECTED_SCHEMA_ID',
    )

    blocked_classifications = (
        ("ZHAO_2025", "H3_LAB_PROTOTYPE"),
        ("MINGOTTI_2025", "H1_THEORETICAL_MODEL"),
        ("SYNTHETIC_LOSS_BENCH_MODBUS_GATEWAY_WITHOUT_EMC_AUTH", "H3_LAB_PROTOTYPE"),
        ("MV_CABLE_SPLICE_BENCH_ONLY_WITHOUT_FIELD_QUALIFICATION", "H3_LAB_PROTOTYPE"),
    )
    for classification, max_state in blocked_classifications:
        for h4_plus_state in H4_PLUS_STATES:
            for eligible_flag in (True, False):
                promoted = _make_valid_record("H04")
                promoted["evidence_classification"] = classification
                promoted["target_maturity_state"] = h4_plus_state
                promoted["h4_plus_eligible"] = eligible_flag
                _require(
                    bool(_validate_record(schema, promoted)),
                    f"FAIL_CLOSED: {classification} não pode promover para {h4_plus_state} "
                    f"(h4_plus_eligible={eligible_flag})",
                )

        bad_eligible = _make_valid_record("H04")
        bad_eligible["evidence_classification"] = classification
        bad_eligible["target_maturity_state"] = max_state
        bad_eligible["h4_plus_eligible"] = True
        _require(
            bool(_validate_record(schema, bad_eligible)),
            f"FAIL_CLOSED: {classification} com h4_plus_eligible=True deve falhar mesmo em {max_state}",
        )

        allowed = _make_valid_record("H04")
        allowed["evidence_classification"] = classification
        allowed["target_maturity_state"] = max_state
        allowed["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, allowed) == [],
            f"{classification} deveria ser aceito em {max_state} com h4_plus_eligible=False",
        )

    # MINGOTTI_2025 é revisão teórica (teto H1_THEORETICAL_MODEL) e não pode promover para H2/H3
    for disallowed_state in ("H2_COMPUTATIONAL_SIMULATION", "H3_LAB_PROTOTYPE"):
        bad_mingotti = _make_valid_record("H04")
        bad_mingotti["evidence_classification"] = "MINGOTTI_2025"
        bad_mingotti["target_maturity_state"] = disallowed_state
        bad_mingotti["h4_plus_eligible"] = False
        _require(
            bool(_validate_record(schema, bad_mingotti)),
            f"FAIL_CLOSED: MINGOTTI_2025 não pode promover para {disallowed_state}",
        )


def test_h04_domain_profile_enforces_zhao_and_mingotti_controls() -> None:
    """Valida vínculo no catálogo H04 e rejeição fail-closed dos controles Zhao e Mingotti."""
    schema = _load_schema()
    h04_catalog = schema["x-arkhe-contract"]["domain_profile_catalog"]["H04"]
    _require(
        h04_catalog["profile_id"] == "H04_ELECTRONIC_SYSTEMS_PROFILE",
        'Falha de asserção de contrato: h04_catalog["profile_id"] == "H04_ELECTRONIC_SYSTEMS_PROFILE"',
    )

    expected_risk_classes = (
        "SYNTHETIC_LOSS_BENCH_MODBUS_GATEWAY_WITHOUT_EMC_AUTH",
        "MV_CABLE_SPLICE_BENCH_ONLY_WITHOUT_FIELD_QUALIFICATION",
    )
    for risk_class in expected_risk_classes:
        _require(
            risk_class in h04_catalog["blocked_extrapolation_risk_classes"],
            f'Falha de asserção de contrato: {risk_class} ausente em h04_catalog["blocked_extrapolation_risk_classes"]',
        )

    expected_controls = (
        "multi_slave_noisy_rs485_field_verified",
        "emc_esd_and_crypto_auth_verified",
        "localized_splice_vs_global_tan_delta_separated",
        "vlf_vs_50hz_dac_pd_attenuation_and_compound_stress_logged",
        "mv_cable_splice_field_qualification_verified",
    )
    for control in expected_controls:
        _require(
            control in h04_catalog["mandatory_domain_controls"],
            f'Falha de asserção de contrato: {control} ausente em h04_catalog["mandatory_domain_controls"]',
        )

    valid_h04 = _make_valid_record("H04")
    _require(
        _validate_record(schema, valid_h04) == [],
        "Falha de asserção de contrato: _validate_record(schema, valid_h04) == []",
    )

    for control in expected_controls:
        false_record = copy.deepcopy(valid_h04)
        false_record["domain_metrology_controls"][control] = False
        _require(
            bool(_validate_record(schema, false_record)),
            f"FAIL_CLOSED: H04 deveria rejeitar {control}=False",
        )

        missing_record = copy.deepcopy(valid_h04)
        missing_record["domain_metrology_controls"].pop(control)
        _require(
            bool(_validate_record(schema, missing_record)),
            f"FAIL_CLOSED: H04 deveria rejeitar ausência de {control}",
        )


def test_rejects_sedlakova_agora_sensors2027_and_four_sectoral_gates_h4_h6_promotion() -> None:
    """Rejeita fail-closed promoção H4–H6 para Sedlakova 2026, Agora 2026, Sensors 2027 e os 4 portões setoriais."""
    schema = _load_schema()
    meta = schema["x-arkhe-contract"]

    # 1. Deduplicação Zhao/Mingotti preservada (zero duplicatas residuais).
    risk_by_cls = {
        item["classification"]: item
        for item in meta["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    }
    _require(
        "ZHAO_2025_BENCH_WITHOUT_ACCREDITED_H04_METROLOGY" not in risk_by_cls,
        "Duplicata ZHAO_2025_BENCH_WITHOUT_ACCREDITED_H04_METROLOGY deve permanecer removida",
    )
    _require(
        "ISOLATED_LAB_MV_CABLE_SPLICE_STANDARDS_REVIEW" not in risk_by_cls,
        "Duplicata ISOLATED_LAB_MV_CABLE_SPLICE_STANDARDS_REVIEW deve permanecer removida",
    )

    # 2. Travas de literatura 2026-2027: Sedlakova 2026, Agora 2026 e Sensors 2027.
    lit_by_cls = {
        item["classification"]: item
        for item in meta["literature_evidence_locks"]["blocked_for_h4_h6"]
    }
    new_literature_specs = (
        ("SEDLAKOVA_2026", "H3_LAB_PROTOTYPE"),
        ("AGORA_2026", "H3_LAB_PROTOTYPE"),
        ("SENSORS_2027", "H3_LAB_PROTOTYPE"),
    )
    for lit_cls, max_state in new_literature_specs:
        _require(lit_cls in lit_by_cls, f"Trava de literatura ausente: {lit_cls}")
        _require(
            lit_by_cls[lit_cls]["max_maturity_state"] == max_state,
            f"max_maturity_state divergente para {lit_cls}",
        )
        _require(
            lit_by_cls[lit_cls]["h4_plus_eligible"] is False,
            f"h4_plus_eligible deve ser False para {lit_cls}",
        )
        for h4_plus_state in H4_PLUS_STATES:
            for eligible_flag in (True, False):
                promoted = _make_valid_record("H01")
                promoted["evidence_classification"] = lit_cls
                promoted["target_maturity_state"] = h4_plus_state
                promoted["h4_plus_eligible"] = eligible_flag
                _require(
                    bool(_validate_record(schema, promoted)),
                    f"FAIL_CLOSED: {lit_cls} não pode promover para {h4_plus_state} "
                    f"(h4_plus_eligible={eligible_flag})",
                )
        allowed = _make_valid_record("H01")
        allowed["evidence_classification"] = lit_cls
        allowed["target_maturity_state"] = max_state
        allowed["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, allowed) == [],
            f"{lit_cls} deveria ser aceito em {max_state} com h4_plus_eligible=False",
        )

    # AGORA_2026 (bancada SDR passiva HackRF One via MCP) tem teto H3_LAB_PROTOTYPE e bloqueia H4–H6.
    ok_agora_h3 = _make_valid_record("H04")
    ok_agora_h3["evidence_classification"] = "AGORA_2026"
    ok_agora_h3["target_maturity_state"] = "H3_LAB_PROTOTYPE"
    ok_agora_h3["h4_plus_eligible"] = False
    _require(
        _validate_record(schema, ok_agora_h3) == [],
        "AGORA_2026 (SDR passivo HackRF One) deveria ser aceito em H3_LAB_PROTOTYPE com h4_plus_eligible=False",
    )

    # 3. Os 4 portões setoriais canônicos (Packaging, Baterias Next-Gen, SiC/GaN/IGBT 800V DC, Space rad-hard/TVAC).
    sectoral_specs = (
        (
            "SG01_ADVANCED_PACKAGING_QUALIFICATION",
            "Packaging",
            "ADVANCED_PACKAGING_SIM_OR_BENCH_WITHOUT_THERMAL_RELIABILITY_QUAL",
            ("H01", "H05"),
            "packaging_thermal_cycling_warpage_and_interconnect_reliability_verified",
        ),
        (
            "SG02_NEXTGEN_BATTERY_SAFETY_QUALIFICATION",
            "Baterias Next-Gen",
            "NEXTGEN_BATTERY_COIN_CELL_WITHOUT_CALORIMETRY_AND_SAFETY_QUAL",
            ("H02",),
            "nextgen_battery_full_cell_calorimetry_and_abuse_safety_verified",
        ),
        (
            "SG03_SIC_GAN_IGBT_800VDC_POWER_QUALIFICATION",
            "SiC/GaN/IGBT 800V DC",
            "SIC_GAN_IGBT_800VDC_SIM_OR_BENCH_WITHOUT_HIPOT_AND_SWITCHING_QUAL",
            ("H04",),
            "sic_gan_igbt_800vdc_hipot_switching_and_htrb_verified",
        ),
        (
            "SG04_SPACE_RADHARD_TVAC_QUALIFICATION",
            "Space rad-hard/TVAC",
            "SPACE_RADHARD_TVAC_SIM_OR_AMBIENT_BENCH_WITHOUT_BEAM_TVAC_QUAL",
            ("H01", "H04", "H05"),
            "space_radhard_tid_see_and_tvac_cycling_verified",
        ),
    )

    sectoral_catalog = meta["sectoral_h4_gates"]
    for gate_id, sector_label, risk_cls, domains, required_control in sectoral_specs:
        _require(gate_id in sectoral_catalog, f"Portão setorial ausente: {gate_id}")
        gate_entry = sectoral_catalog[gate_id]
        _require(gate_entry["sector"] == sector_label, f"Setor divergente em {gate_id}")
        _require(
            gate_entry["extrapolation_risk_class"] == risk_cls,
            f"Classe de risco divergente em {gate_id}",
        )
        _require(
            tuple(gate_entry["affected_domains"]) == domains,
            f"Domínios afetados divergentes em {gate_id}",
        )
        _require(
            gate_entry["h4_plus_eligible"] is False,
            f"h4_plus_eligible deve ser False em {gate_id}",
        )
        _require(
            risk_cls in risk_by_cls and risk_by_cls[risk_cls]["sectoral_gate_id"] == gate_id,
            f"Vínculo canônico {gate_id} <-> {risk_cls} ausente em extrapolation_risk_locks",
        )

        for domain_id in domains:
            for h4_plus_state in H4_PLUS_STATES:
                for eligible_flag in (True, False):
                    promoted = _make_valid_record(domain_id)
                    promoted["evidence_classification"] = risk_cls
                    promoted["target_maturity_state"] = h4_plus_state
                    promoted["h4_plus_eligible"] = eligible_flag
                    _require(
                        bool(_validate_record(schema, promoted)),
                        f"FAIL_CLOSED: {risk_cls} ({domain_id}) não pode promover para "
                        f"{h4_plus_state} (h4_plus_eligible={eligible_flag})",
                    )

            bad_ctrl = _make_valid_record(domain_id)
            bad_ctrl["domain_metrology_controls"][required_control] = False
            _require(
                bool(_validate_record(schema, bad_ctrl)),
                f"FAIL_CLOSED: {domain_id} deve rejeitar {required_control}=False ({gate_id})",
            )


def test_extrapolation_risk_locks_have_unique_source_and_classification_no_duplicates() -> None:
    """Garante unicidade de classification e source_reference em extrapolation_risk_locks (sem duplicatas Zhao/Mingotti)."""
    schema = _load_schema()
    meta = schema["x-arkhe-contract"]
    extrapolation_entries = meta["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    literature_entries = meta["literature_evidence_locks"]["blocked_for_h4_h6"]

    extrapolation_classes = [item["classification"] for item in extrapolation_entries]
    literature_classes = [item["classification"] for item in literature_entries]
    _require(
        len(extrapolation_classes) == len(set(extrapolation_classes)),
        f"FAIL_CLOSED: classificações duplicadas em extrapolation_risk_locks: {extrapolation_classes}",
    )
    _require(
        len(literature_classes) == len(set(literature_classes)),
        f"FAIL_CLOSED: classificações duplicadas em literature_evidence_locks: {literature_classes}",
    )
    _require(
        set(extrapolation_classes).isdisjoint(set(literature_classes)),
        "FAIL_CLOSED: interseção proibida entre extrapolation_risk_locks e literature_evidence_locks",
    )

    raw_sources = [item["source_reference"] for item in extrapolation_entries]
    canonical_sources = [src.split("(", 1)[0].strip().lower() for src in raw_sources]
    _require(
        len(raw_sources) == len(set(raw_sources)),
        f"FAIL_CLOSED: source_reference duplicado em extrapolation_risk_locks: {raw_sources}",
    )
    _require(
        len(canonical_sources) == len(set(canonical_sources)),
        f"FAIL_CLOSED: fonte canônica duplicada em extrapolation_risk_locks: {canonical_sources}",
    )

    enum_classes = set(schema["$defs"]["EvidenceClassificationId"]["enum"])
    for removed_dup in (
        "ZHAO_2025_BENCH_WITHOUT_ACCREDITED_H04_METROLOGY",
        "ISOLATED_LAB_MV_CABLE_SPLICE_STANDARDS_REVIEW",
    ):
        _require(
            removed_dup not in extrapolation_classes,
            f"FAIL_CLOSED: entrada redundante {removed_dup} ainda presente em extrapolation_risk_locks",
        )
        _require(
            removed_dup not in enum_classes,
            f"FAIL_CLOSED: entrada redundante {removed_dup} ainda presente em EvidenceClassificationId.enum",
        )


def test_agora_sdr_mcp_reference_and_cap_exact() -> None:
    """Valida correção factual exata de AGORA_2026 (Popescu & Stanescu, Sensors 2027, 27(1), 43) e DOIs/modos de falha de SEDLAKOVA_2026 e SENSORS_2027."""
    schema = _load_schema()
    lit_by_cls = {
        item["classification"]: item
        for item in schema["x-arkhe-contract"]["literature_evidence_locks"]["blocked_for_h4_h6"]
    }

    agora = lit_by_cls["AGORA_2026"]
    _require(
        agora["source_reference"]
        == "Popescu & Stanescu, Sensors 2027, 27(1), 43 (doi:10.3390/s0004750511)",
        f"Referência bibliográfica de AGORA_2026 divergente: {agora.get('source_reference')!r}",
    )
    _require(
        agora["doi"] == "10.3390/s0004750511",
        f"DOI de AGORA_2026 divergente: {agora.get('doi')!r}",
    )
    _require(
        agora["hardware_bench"] == "HackRF One",
        f"Bancada de AGORA_2026 deve ser 'HackRF One', obtido {agora.get('hardware_bench')!r}",
    )
    _require(
        agora["allow_tx"] is False,
        "FAIL_CLOSED: AGORA_2026 exige allow_tx=False (SDR passivo via MCP)",
    )
    _require(
        agora["iso_iec_17025_eligible"] is False,
        "FAIL_CLOSED: AGORA_2026 deve permanecer bloqueado para acreditação ISO/IEC 17025",
    )
    _require(
        agora["max_maturity_state"] == "H3_LAB_PROTOTYPE",
        f"Teto de AGORA_2026 deve ser H3_LAB_PROTOTYPE, obtido {agora.get('max_maturity_state')!r}",
    )
    _require(
        agora["h4_plus_eligible"] is False,
        "FAIL_CLOSED: AGORA_2026 deve manter h4_plus_eligible=False",
    )
    _require(
        "ALLOW_TX=False" in agora["description"] and "ISO/IEC 17025" in agora["description"],
        "Descrição de AGORA_2026 deve explicitar ALLOW_TX=False e bloqueio ISO/IEC 17025",
    )
    _require(
        bool(agora.get("failure_modes")),
        "AGORA_2026 deve declarar failure_modes não vazios",
    )

    # Aceito em H3_LAB_PROTOTYPE com h4_plus_eligible=False, rejeitado com h4_plus_eligible=True ou H4–H6.
    allowed_h3 = _make_valid_record("H04")
    allowed_h3["evidence_classification"] = "AGORA_2026"
    allowed_h3["target_maturity_state"] = "H3_LAB_PROTOTYPE"
    allowed_h3["h4_plus_eligible"] = False
    _require(
        _validate_record(schema, allowed_h3) == [],
        "AGORA_2026 deveria ser aceito no teto H3_LAB_PROTOTYPE com h4_plus_eligible=False",
    )

    bad_h3_eligible = copy.deepcopy(allowed_h3)
    bad_h3_eligible["h4_plus_eligible"] = True
    _require(
        bool(_validate_record(schema, bad_h3_eligible)),
        "FAIL_CLOSED: AGORA_2026 com h4_plus_eligible=True deve ser rejeitado mesmo em H3",
    )

    for h4_plus_state in H4_PLUS_STATES:
        for eligible_flag in (True, False):
            promoted = copy.deepcopy(allowed_h3)
            promoted["target_maturity_state"] = h4_plus_state
            promoted["h4_plus_eligible"] = eligible_flag
            _require(
                bool(_validate_record(schema, promoted)),
                f"FAIL_CLOSED: AGORA_2026 não pode promover para {h4_plus_state} (h4_plus_eligible={eligible_flag})",
            )

    # SEDLAKOVA_2026 e SENSORS_2027 enriquecidos com DOIs e modos de falha.
    for cls_name, expected_doi in (
        ("SEDLAKOVA_2026", "10.3390/bioengineering13111291"),
        ("SENSORS_2027", "10.3390/s27010220"),
    ):
        entry = lit_by_cls[cls_name]
        _require(
            entry.get("doi") == expected_doi,
            f"DOI divergente em {cls_name}: esperado {expected_doi!r}, obtido {entry.get('doi')!r}",
        )
        _require(
            isinstance(entry.get("failure_modes"), list) and len(entry["failure_modes"]) >= 3,
            f"{cls_name} deve declarar failure_modes explícitos",
        )
        _require(
            entry.get("max_maturity_state") == "H3_LAB_PROTOTYPE"
            and entry.get("h4_plus_eligible") is False,
            f"{cls_name} deve manter teto H3_LAB_PROTOTYPE e h4_plus_eligible=False",
        )


def test_sg05_rtl_verification_post_silicon_gate_fail_closed() -> None:
    """Valida portão setorial SG05 (RTL != Pós-Silício != H4/H6) e trava de bancada ESP32-S31 em modo fail-closed."""
    schema = _load_schema()
    domains_schema = json.loads((REPO_ROOT / DOMAINS_SCHEMA_REL_PATH).read_text(encoding="utf-8"))

    gate_id = "SG05_RTL_VERIFICATION_AND_POST_SILICON_GATE"
    rtl_risk_cls = "RTL_LINTED_OR_SIMULATED_WITHOUT_SYNTHESIS_TIMING_AND_POST_SILICON_QUAL"
    esp32_lock_cls = "ESP32_S31_BENCH_PROTOTYPE_WITHOUT_ACCREDITED_QUAL"
    required_ctrl = "rtl_synthesis_timing_and_post_silicon_verified"
    expected_chain = (
        "RTL_LINTED_OR_SIMULATED != SYNTHESIS_TIMING_CLEAN != POST_SILICON_VERIFIED != H4/H6"
    )
    expected_stages = [
        "RTL_LINTED_OR_SIMULATED",
        "SYNTHESIS_TIMING_CLEAN",
        "POST_SILICON_VERIFIED",
    ]

    cal_gate = schema["x-arkhe-contract"]["sectoral_h4_gates"][gate_id]
    mat_gate = domains_schema["x-arkhe-contract"]["sectoral_h4_transition_gates"][gate_id]
    for label, gate_obj in (("calibration", cal_gate), ("domains_maturity", mat_gate)):
        _require(gate_obj["gate_id"] == gate_id, f"gate_id divergente em {label}")
        _require(
            gate_obj["affected_domains"] == ["H01", "H04"],
            f"affected_domains divergente em {label}",
        )
        _require(
            gate_obj["non_equivalence_chain"] == expected_chain,
            f"Cadeia de não-equivalência SG05 divergente em {label}",
        )
        _require(
            gate_obj["distinct_verification_stages"] == expected_stages,
            f"Estágios distintos SG05 divergentes em {label}",
        )
        _require(
            gate_obj["bench_hardware_lock"] == "ESP32-S31",
            f"Trava de bancada ESP32-S31 ausente em {label}",
        )
        _require(
            gate_obj["bench_hardware_lock_classification"] == esp32_lock_cls,
            f"Classificação de trava ESP32-S31 divergente em {label}",
        )

    _require(
        cal_gate["extrapolation_risk_class"] == rtl_risk_cls
        and mat_gate["mirrored_extrapolation_risk_class"] == rtl_risk_cls,
        "Espelhamento SG05 <-> classe de risco RTL divergente entre contratos",
    )
    _require(
        cal_gate["h4_plus_eligible"] is False
        and mat_gate["requires_physical_qualification"] is True
        and mat_gate["simulation_or_bench_only_eligible"] is False,
        "SG05 deve bloquear promoção H4+ sem qualificação física acreditada",
    )

    risk_by_cls = {
        item["classification"]: item
        for item in schema["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    }
    rtl_lock = risk_by_cls[rtl_risk_cls]
    _require(
        rtl_lock["sectoral_gate_id"] == gate_id
        and rtl_lock["max_maturity_state"] == "H2_COMPUTATIONAL_SIMULATION"
        and rtl_lock["h4_plus_eligible"] is False,
        "Trava RTL SG05 deve ter teto H2_COMPUTATIONAL_SIMULATION e h4_plus_eligible=False",
    )
    esp32_lock = risk_by_cls[esp32_lock_cls]
    _require(
        esp32_lock["sectoral_gate_id"] == gate_id
        and esp32_lock["hardware_bench"] == "ESP32-S31"
        and esp32_lock["max_maturity_state"] == "H3_LAB_PROTOTYPE"
        and esp32_lock["h4_plus_eligible"] is False,
        "Trava de bancada ESP32-S31 deve ter teto H3_LAB_PROTOTYPE e h4_plus_eligible=False",
    )

    # RTL lint/simulação não pode promover para H3_LAB_PROTOTYPE nem H4–H6.
    for domain_id in ("H01", "H04"):
        for forbidden_state in ("H3_LAB_PROTOTYPE", *H4_PLUS_STATES):
            for eligible_flag in (True, False):
                bad_rtl = _make_valid_record(domain_id)
                bad_rtl["evidence_classification"] = rtl_risk_cls
                bad_rtl["target_maturity_state"] = forbidden_state
                bad_rtl["h4_plus_eligible"] = eligible_flag
                _require(
                    bool(_validate_record(schema, bad_rtl)),
                    f"FAIL_CLOSED: {rtl_risk_cls} ({domain_id}) não pode promover para "
                    f"{forbidden_state} (h4_plus_eligible={eligible_flag})",
                )

        ok_rtl_h2 = _make_valid_record(domain_id)
        ok_rtl_h2["evidence_classification"] = rtl_risk_cls
        ok_rtl_h2["target_maturity_state"] = "H2_COMPUTATIONAL_SIMULATION"
        ok_rtl_h2["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, ok_rtl_h2) == [],
            f"{rtl_risk_cls} ({domain_id}) deveria ser aceito em H2_COMPUTATIONAL_SIMULATION",
        )

        # Bancada ESP32-S31 aceita em H3_LAB_PROTOTYPE com h4_plus_eligible=False, bloqueada em H4–H6.
        for h4_plus_state in H4_PLUS_STATES:
            for eligible_flag in (True, False):
                bad_esp32 = _make_valid_record(domain_id)
                bad_esp32["evidence_classification"] = esp32_lock_cls
                bad_esp32["target_maturity_state"] = h4_plus_state
                bad_esp32["h4_plus_eligible"] = eligible_flag
                _require(
                    bool(_validate_record(schema, bad_esp32)),
                    f"FAIL_CLOSED: ESP32-S31 ({domain_id}) não pode promover para "
                    f"{h4_plus_state} (h4_plus_eligible={eligible_flag})",
                )

        ok_esp32_h3 = _make_valid_record(domain_id)
        ok_esp32_h3["evidence_classification"] = esp32_lock_cls
        ok_esp32_h3["target_maturity_state"] = "H3_LAB_PROTOTYPE"
        ok_esp32_h3["h4_plus_eligible"] = False
        _require(
            _validate_record(schema, ok_esp32_h3) == [],
            f"ESP32-S31 ({domain_id}) deveria ser aceito em H3_LAB_PROTOTYPE com h4_plus_eligible=False",
        )

        bad_ctrl = _make_valid_record(domain_id)
        bad_ctrl["domain_metrology_controls"][required_ctrl] = False
        _require(
            bool(_validate_record(schema, bad_ctrl)),
            f"FAIL_CLOSED: {domain_id} deve rejeitar {required_ctrl}=False (SG05)",
        )
