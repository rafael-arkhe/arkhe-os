"""Suíte consumidora fail-closed para ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.schema.json`
(executado por `.github/workflows/contracts-guard.yml`), garantindo:
- separação epistêmica estrita: gêmeo digital nunca substitui ensaio físico
  (`digital_twin_replaces_physical_test: false`), nunca concede homologação
  (`digital_twin_grants_homologation: false`) e nunca promove maturidade além de `H2`
  sozinho (`simulation_promotes_beyond_h2_alone: false`);
- trava de Fase 0 restringindo `FASE_0` a `STAGE_0_COMPUTATIONAL_VERIFICATION_ONLY`,
  `physical_correlation_claimed: false` e `max_maturity_state_supported` <= `H2`;
- envelope operacional de validade sem extrapolação silenciosa e política fail-closed de
  invalidação por deriva ou calibração expirada;
- alinhamento VVUQ com `RealityIR.Physical`, separação de validador independente (proibindo
  autoverificação e `AACA`) e travas imutáveis de Fase 0.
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
SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.schema.json"
)

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1.schema.json"
)
COMPUTATIONAL_STATES = {
    "H0_RESEARCH",
    "H1_THEORETICAL_MODEL",
    "H2_COMPUTATIONAL_SIMULATION",
}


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
            "digital_twin_replaces_physical_test",
            "digital_twin_grants_homologation",
            "simulation_promotes_beyond_h2_alone",
        ):
            expected = schema["properties"][const_key]["const"]
            if record.get(const_key) != expected:
                errors.append(f"$.{const_key}: divergente de const {expected!r}")
        if record.get("deployment_phase") == "FASE_0":
            if record.get("validation_stage") != "STAGE_0_COMPUTATIONAL_VERIFICATION_ONLY":
                errors.append("$.validation_stage: FASE_0 exige STAGE_0")
            if record.get("physical_correlation_claimed") is not False:
                errors.append("$.physical_correlation_claimed: FASE_0 exige false")
            if record.get("max_maturity_state_supported") not in COMPUTATIONAL_STATES:
                errors.append("$.max_maturity_state_supported: FASE_0 limitada a H0-H2")
        if record.get("physical_correlation_claimed") is False:
            if record.get("max_maturity_state_supported") not in COMPUTATIONAL_STATES:
                errors.append(
                    "$.max_maturity_state_supported: sem correlação física fica limitada a H0-H2"
                )
        ve = record.get("validity_envelope", {})
        if ve.get("extrapolation_beyond_envelope_allowed") is not False:
            errors.append(
                "$.validity_envelope.extrapolation_beyond_envelope_allowed deve ser false"
            )
        dip = record.get("drift_invalidation_policy", {})
        if dip.get("silent_auto_recalibration_allowed") is not False:
            errors.append(
                "$.drift_invalidation_policy.silent_auto_recalibration_allowed deve ser false"
            )
        vs = record.get("validator_separation", {})
        if re.search(
            r"(^|[^A-Za-z0-9])[Aa][Aa][Cc][Aa]($|[^A-Za-z0-9])",
            str(vs.get("independent_validator_entity_id", "")),
        ):
            errors.append("$.validator_separation.independent_validator_entity_id proíbe AACA")
        dp = record.get("discrepancy_protocol", {})
        dm = dp.get("discrepancy_metrics", [])
        if isinstance(dm, list) and len(dm) != len(set(dm)):
            errors.append(
                "$.discrepancy_protocol.discrepancy_metrics: "
                "itens duplicados proibidos (uniqueItems: true)"
            )

    if _parse_strict_rfc3339_utc(record.get("recorded_at_utc", "")) is None:
        errors.append("$.recorded_at_utc: RFC 3339 UTC estrito inválido")

    vs = record.get("validator_separation", {})
    if vs.get("twin_author_entity_id") == vs.get("independent_validator_entity_id"):
        errors.append(
            "$.validator_separation: autoverificação proibida "
            "(twin_author_entity_id == independent_validator_entity_id)"
        )

    return errors


def _make_valid_record(
    *,
    domain_id: str = "H01",
    deployment_phase: str = "FASE_0",
    validation_stage: str = "STAGE_0_COMPUTATIONAL_VERIFICATION_ONLY",
    max_maturity: str = "H2_COMPUTATIONAL_SIMULATION",
    physical_correlation_claimed: bool = False,
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware.digital_twin_validation_protocol.v0.1",
        "contract_id": "ARKHE-HARDWARE-DIGITAL-TWIN-VALIDATION-PROTOCOL-v0.1",
        "protocol_record_id": f"hdtv-{domain_id.lower()}-2026-001",
        "domain_id": domain_id,
        "deployment_phase": deployment_phase,
        "validation_stage": validation_stage,
        "max_maturity_state_supported": max_maturity,
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
        "FREEZE": "NOT_AUTHORIZED",
        "authority_eligible": False,
        "self_verification_allowed": False,
        "digital_twin_replaces_physical_test": False,
        "digital_twin_grants_homologation": False,
        "simulation_promotes_beyond_h2_alone": False,
        "physical_correlation_claimed": physical_correlation_claimed,
        "vvuq_discipline": {
            "specification_id": "REALITY-COMPILER-ARCHITECTURE-v0.1-draft",
            "canonical_contract_path": (
                "rafael-arkhe/arkhe-chain/python/reality_compiler/ir_contracts.py"
            ),
            "reality_ir_extension": "RealityIR.Physical",
            "code_verification_completed": True,
            "solution_convergence_verified": True,
            "sensitivity_analysis_completed": True,
            "uncertainty_quantified": True,
            "approximations_declared": True,
        },
        "validity_envelope": {
            "envelope_id": f"env-{domain_id.lower()}-nominal-01",
            "operating_regime_description": "Regime térmico e elétrico nominal sob 293K-358K.",
            "bounded_parameters": [
                "temperature_k in [293.15, 358.15]",
                "supply_voltage_v in [0.75, 1.10]",
            ],
            "out_of_envelope_action": "FAIL_CLOSED_DEGRADE_TO_INDETERMINATE",
            "extrapolation_beyond_envelope_allowed": False,
        },
        "discrepancy_protocol": {
            "preregistered_protocol_digest": "sha256:" + "7" * 64,
            "discrepancy_metrics": ["RMSE", "MAX_ABSOLUTE_RESIDUAL", "NORMALIZED_CHI_SQUARE"],
            "max_normalized_residual": 2.0,
            "physical_reference_required_for_validation": True,
        },
        "drift_invalidation_policy": {
            "calibration_expired_invalidates_twin": True,
            "envelope_breach_verdict": "INDETERMINATE",
            "silent_auto_recalibration_allowed": False,
        },
        "validator_separation": {
            "twin_author_entity_id": "arkhe-twin-modeling-team-01",
            "independent_validator_entity_id": "independent-vvuq-auditor-08",
            "disjoint_validator_rule": "twin_author_entity_id != independent_validator_entity_id",
        },
        "twin_model_digest": "sha256:" + "8" * 64,
        "recorded_at_utc": "2026-02-01T17:00:00Z",
        "immutable_contract_refs": {
            "domains_maturity_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
            ),
            "calibration_profiles_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
            ),
            "semantic_validation_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json"
            ),
            "provenance_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
            ),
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


@pytest.mark.parametrize("domain_id", ["H01", "H02", "H03", "H04", "H05"])
def test_valid_phase0_digital_twin_records_pass_for_all_domains(domain_id: str) -> None:
    schema = _load_schema()
    record = _make_valid_record(domain_id=domain_id)
    _require(
        _validate_record(schema, record) == [],
        "Falha de asserção de contrato: _validate_record(schema, record) == []",
    )


def test_phase0_cannot_claim_physical_correlation_or_h3_plus() -> None:
    schema = _load_schema()

    claim_corr = _make_valid_record(physical_correlation_claimed=True)
    _require(
        _validate_record(schema, claim_corr),
        "Falha de asserção de contrato: _validate_record(schema, claim_corr)",
    )

    claim_h3 = _make_valid_record(max_maturity="H3_LAB_PROTOTYPE")
    _require(
        _validate_record(schema, claim_h3),
        "Falha de asserção de contrato: _validate_record(schema, claim_h3)",
    )

    claim_stage2 = _make_valid_record(validation_stage="STAGE_2_INDEPENDENT_METROLOGY_CORRELATION")
    _require(
        _validate_record(schema, claim_stage2),
        "Falha de asserção de contrato: _validate_record(schema, claim_stage2)",
    )


def test_computational_only_without_physical_correlation_cannot_exceed_h2() -> None:
    schema = _load_schema()
    record = _make_valid_record(
        deployment_phase="FASE_2",
        validation_stage="STAGE_1_BENCH_BENCHMARKING",
        max_maturity="H4_INDEPENDENT_METROLOGY",
        physical_correlation_claimed=False,
    )
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_envelope_extrapolation_and_silent_recalibration_fail_closed() -> None:
    schema = _load_schema()

    extrap = _make_valid_record()
    extrap["validity_envelope"]["extrapolation_beyond_envelope_allowed"] = True
    _require(
        _validate_record(schema, extrap),
        "Falha de asserção de contrato: _validate_record(schema, extrap)",
    )

    auto_recal = _make_valid_record()
    auto_recal["drift_invalidation_policy"]["silent_auto_recalibration_allowed"] = True
    _require(
        _validate_record(schema, auto_recal),
        "Falha de asserção de contrato: _validate_record(schema, auto_recal)",
    )


def test_self_validation_and_aaca_validator_fail_closed() -> None:
    schema = _load_schema()

    self_val = _make_valid_record()
    self_val["validator_separation"]["independent_validator_entity_id"] = self_val[
        "validator_separation"
    ]["twin_author_entity_id"]
    _require(
        _validate_record(schema, self_val),
        "Falha de asserção de contrato: _validate_record(schema, self_val)",
    )

    aaca_val = _make_valid_record()
    aaca_val["validator_separation"]["independent_validator_entity_id"] = "arkhe-AACA-twin"
    _require(
        _validate_record(schema, aaca_val),
        "Falha de asserção de contrato: _validate_record(schema, aaca_val)",
    )


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("digital_twin_replaces_physical_test", True),
        ("digital_twin_grants_homologation", True),
        ("simulation_promotes_beyond_h2_alone", True),
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("INDUSTRIAL_VALIDATION", "ESTABLISHED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
        ("self_verification_allowed", True),
    ],
)
def test_digital_twin_and_phase0_invariants_cannot_be_weakened(field: str, bad_value: Any) -> None:
    schema = _load_schema()
    record = copy.deepcopy(_make_valid_record())
    record[field] = bad_value
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_fallback_unique_items_discrepancy_metrics_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercita explicitamente o ramo fallback stdlib para uniqueItems em discrepancy_metrics."""
    monkeypatch.setattr(sys.modules[__name__], "Draft202012Validator", None)
    schema = _load_schema()

    valid = _make_valid_record()
    _require(
        _validate_record(schema, valid) == [],
        "Falha de asserção de contrato: _validate_record(schema, valid) == []",
    )

    dup_metrics = _make_valid_record()
    dup_metrics["discrepancy_protocol"]["discrepancy_metrics"] = ["RMSE", "RMSE"]
    errors = _validate_record(schema, dup_metrics)
    _require(
        any(
            "$.discrepancy_protocol.discrepancy_metrics" in err and "uniqueItems: true" in err
            for err in errors
        ),
        f"FAIL_CLOSED: fallback deveria rejeitar discrepancy_metrics duplicados; erros={errors}",
    )
