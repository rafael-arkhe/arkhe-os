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

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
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


def _load_schema() -> dict[str, Any]:
    return json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))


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
    assert schema["$schema"] == EXPECTED_DRAFT
    assert schema["$id"] == EXPECTED_SCHEMA_ID
    assert schema["additionalProperties"] is False
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)

    domains_schema = json.loads((REPO_ROOT / DOMAINS_SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    assert set(schema["x-arkhe-contract"]["domain_profile_catalog"].keys()) == set(
        domains_schema["x-arkhe-contract"]["domains"].keys()
    )


@pytest.mark.parametrize("domain_id", ["H01", "H02", "H03", "H04", "H05"])
def test_valid_records_pass_for_all_domains_h01_to_h05(domain_id: str) -> None:
    schema = _load_schema()
    record = _make_valid_record(domain_id)
    assert _validate_record(schema, record) == []


def test_domain_to_profile_mismatch_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H02")
    record["domain_profile_id"] = "H01_COMPUTING_METROLOGY_PROFILE"
    assert _validate_record(schema, record)


def test_cross_domain_measurand_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H03")
    record["measurand_profiles"][0]["measurand_class"] = "TIMING_JITTER_PS"
    assert _validate_record(schema, record)


def test_h02_interval_above_180_days_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H02")
    record["calibration_window"]["max_calibration_interval_days"] = 365
    assert _validate_record(schema, record)


def test_expired_or_inverted_calibration_window_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["calibration_window"]["calibration_valid_until_utc"] = "2026-01-15T10:00:00Z"
    assert _validate_record(schema, record)


def test_invalid_calendar_rfc3339_timestamp_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["recorded_at_utc"] = "2026-02-30T12:00:00Z"
    assert _validate_record(schema, record)


def test_self_verification_and_aaca_certifier_fail_closed() -> None:
    schema = _load_schema()

    self_ver = _make_valid_record("H04")
    self_ver["metrology_authority"]["metrology_certifier_entity_id"] = self_ver[
        "metrology_authority"
    ]["executor_entity_id"]
    assert _validate_record(schema, self_ver)

    aaca_cert = _make_valid_record("H04")
    aaca_cert["metrology_authority"]["metrology_certifier_entity_id"] = "arkhe-AACA-certifier"
    assert _validate_record(schema, aaca_cert)


def test_uncertainty_budget_exceeded_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H05")
    record["uncertainty_budget"]["expanded_uncertainty_percent"] = 0.75
    record["uncertainty_budget"]["max_relative_uncertainty_percent"] = 0.5
    assert _validate_record(schema, record)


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
    assert _validate_record(schema, record)


def test_unknown_additional_property_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record("H01")
    record["unexpected_override"] = True
    assert _validate_record(schema, record)
