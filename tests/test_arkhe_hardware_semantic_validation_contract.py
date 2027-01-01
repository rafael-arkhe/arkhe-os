"""Suíte consumidora fail-closed para ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json`
(executado por `.github/workflows/contracts-guard.yml`), garantindo:
- consistência dimensional e obrigatoriedade do sistema SI (`si_unit_system_enforced: true`);
- checagem de leis de conservação e limites físicos por domínio `H01–H05`;
- separação epistêmica 1:1 com `DataOrigin` e `EpistemicCategory` de `reality_compiler/ir_contracts.py`
  (rejeitando promoção de `simulation`/`synthetic`/`MODEL`/`HYPOTHESIS` como
  `PHYSICAL_EMPIRICAL_MEASUREMENT`);
- proibição de exclusão silenciosa de *outliers* (`silent_outlier_deletion_allowed: false`);
- veredito fechado (`PASS_IN_SCOPE` exige checagens verdadeiras e `violation_codes == []`;
  qualquer outro veredito exige `violation_codes` não vazio);
- disjunção do auditor semântico, bloqueio de `AACA` e travas de Fase 0.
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
    "docs/contracts/ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json"
)

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1.schema.json"
)

SYNTHETIC_ORIGINS = {"simulation", "synthetic", "theoretical", "derived", "unknown"}
NON_EMPIRICAL_CATEGORIES = {
    "MODEL",
    "HYPOTHESIS",
    "ASSUMPTION",
    "INFERENCE",
    "PREDICTION",
    "UNKNOWN",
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
            "FREEZE",
            "authority_eligible",
            "self_verification_allowed",
        ):
            expected = schema["properties"][const_key]["const"]
            if record.get(const_key) != expected:
                errors.append(f"$.{const_key}: divergente de const {expected!r}")
        if (
            record.get("claimed_evidence_class") == "PHYSICAL_EMPIRICAL_MEASUREMENT"
            and record.get("data_origin") in SYNTHETIC_ORIGINS
        ):
            if record.get("semantic_verdict") != "REJECT_EPISTEMIC_MISCLASSIFICATION":
                errors.append(
                    "$: origem sintética/simulada reivindicada como física exige rejeição"
                )
            if "SYNTHETIC_CLAIMED_AS_PHYSICAL" not in record.get("violation_codes", []):
                errors.append("$.violation_codes: exige SYNTHETIC_CLAIMED_AS_PHYSICAL")
        if (
            record.get("claimed_evidence_class") == "PHYSICAL_EMPIRICAL_MEASUREMENT"
            and record.get("epistemic_category") in NON_EMPIRICAL_CATEGORIES
        ):
            if record.get("semantic_verdict") != "REJECT_EPISTEMIC_MISCLASSIFICATION":
                errors.append("$: categoria não empírica reivindicada como física exige rejeição")
            if "NON_EMPIRICAL_CATEGORY_AS_PHYSICAL" not in record.get("violation_codes", []):
                errors.append("$.violation_codes: exige NON_EMPIRICAL_CATEGORY_AS_PHYSICAL")
        verdict = record.get("semantic_verdict")
        vc = record.get("violation_codes", [])
        pbc = record.get("physical_bounds_check", {})
        if verdict == "PASS_IN_SCOPE":
            if vc:
                errors.append("$.violation_codes: deve ser vazio em PASS_IN_SCOPE")
            if not record.get("dimensional_check", {}).get("dimensional_consistency_verified"):
                errors.append("$.dimensional_check: exige dimensional_consistency_verified=true")
            if not (
                pbc.get("conservation_laws_satisfied")
                and pbc.get("domain_physical_limits_satisfied")
            ):
                errors.append("$.physical_bounds_check: exige leis de conservação e limites true")
        elif not vc:
            errors.append("$.violation_codes: obrigatório quando veredito != PASS_IN_SCOPE")
        if isinstance(vc, list) and len(vc) != len(set(vc)):
            errors.append("$.violation_codes: itens duplicados proibidos (uniqueItems: true)")
        clc = pbc.get("conservation_laws_checked", [])
        if isinstance(clc, list) and len(clc) != len(set(clc)):
            errors.append(
                "$.physical_bounds_check.conservation_laws_checked: "
                "itens duplicados proibidos (uniqueItems: true)"
            )
        si = record.get("statistical_integrity", {})
        if si.get("silent_outlier_deletion_allowed") is not False:
            errors.append("$.statistical_integrity.silent_outlier_deletion_allowed deve ser false")
        aud = record.get("auditor_separation", {})
        if re.search(
            r"(^|[^A-Za-z0-9])[Aa][Aa][Cc][Aa]($|[^A-Za-z0-9])",
            str(aud.get("semantic_auditor_entity_id", "")),
        ):
            errors.append("$.auditor_separation.semantic_auditor_entity_id proíbe AACA")

    if _parse_strict_rfc3339_utc(record.get("recorded_at_utc", "")) is None:
        errors.append("$.recorded_at_utc: RFC 3339 UTC estrito inválido")

    aud = record.get("auditor_separation", {})
    if aud.get("producer_entity_id") == aud.get("semantic_auditor_entity_id"):
        errors.append(
            "$.auditor_separation: autoverificação proibida "
            "(producer_entity_id == semantic_auditor_entity_id)"
        )

    si = record.get("statistical_integrity", {})
    if (
        isinstance(si.get("retained_sample_count"), int)
        and isinstance(si.get("raw_sample_count"), int)
        and si["retained_sample_count"] > si["raw_sample_count"]
    ):
        errors.append(
            "$.statistical_integrity: retained_sample_count não pode exceder raw_sample_count"
        )

    return errors


def _make_valid_record(
    *,
    claimed_class: str = "COMPUTATIONAL_OR_ANALYTICAL",
    data_origin: str = "simulation",
    epistemic_category: str = "MODEL",
    verdict: str = "PASS_IN_SCOPE",
    violation_codes: list[str] | None = None,
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware.semantic_validation.v0.1",
        "contract_id": "ARKHE-HARDWARE-SEMANTIC-VALIDATION-CONTRACT-v0.1",
        "validation_record_id": "hsvc-h03-2026-001",
        "domain_id": "H03",
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "authority_eligible": False,
        "self_verification_allowed": False,
        "claimed_evidence_class": claimed_class,
        "data_origin": data_origin,
        "epistemic_category": epistemic_category,
        "dimensional_check": {
            "si_unit_system_enforced": True,
            "dimensional_consistency_verified": True,
            "unit_conversion_audit_ref": "SI-AUDIT-H03-2026-01",
        },
        "physical_bounds_check": {
            "conservation_laws_checked": [
                "ENERGY_CONSERVATION",
                "SECOND_LAW_THERMODYNAMICS",
            ],
            "conservation_laws_satisfied": True,
            "domain_physical_limits_satisfied": True,
            "checked_limit_refs": [
                "SHOCKLEY-QUEISSER-SINGLE-JUNCTION-LIMIT",
                "AM1.5G-IRRADIANCE-CONSERVATION",
            ],
        },
        "statistical_integrity": {
            "silent_outlier_deletion_allowed": False,
            "missing_data_imputation_disclosed": True,
            "uncertainty_propagation_method": "GUM_LAW_OF_PROPAGATION",
            "raw_sample_count": 200,
            "retained_sample_count": 200,
        },
        "auditor_separation": {
            "producer_entity_id": "arkhe-pv-modeling-team-01",
            "semantic_auditor_entity_id": "independent-semantic-auditor-03",
            "disjoint_auditor_rule": "producer_entity_id != semantic_auditor_entity_id",
        },
        "semantic_verdict": verdict,
        "violation_codes": violation_codes if violation_codes is not None else [],
        "input_artifact_digest": "sha256:" + "5" * 64,
        "recorded_at_utc": "2026-02-01T16:00:00Z",
        "immutable_contract_refs": {
            "domains_maturity_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
            ),
            "calibration_profiles_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
            ),
            "ingestion_state_machine_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json"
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


def test_valid_computational_and_empirical_records_pass() -> None:
    schema = _load_schema()
    _require(
        _validate_record(schema, _make_valid_record()) == [],
        "Falha de asserção de contrato: _validate_record(schema, _make_valid_record()) == []",
    )

    empirical = _make_valid_record(
        claimed_class="PHYSICAL_EMPIRICAL_MEASUREMENT",
        data_origin="experiment",
        epistemic_category="EVIDENCE",
    )
    _require(
        _validate_record(schema, empirical) == [],
        "Falha de asserção de contrato: _validate_record(schema, empirical) == []",
    )


def test_simulation_or_model_claimed_as_physical_cannot_pass() -> None:
    schema = _load_schema()

    bad_sim = _make_valid_record(
        claimed_class="PHYSICAL_EMPIRICAL_MEASUREMENT",
        data_origin="simulation",
        epistemic_category="MODEL",
        verdict="PASS_IN_SCOPE",
        violation_codes=[],
    )
    _require(
        _validate_record(schema, bad_sim),
        "Falha de asserção de contrato: _validate_record(schema, bad_sim)",
    )

    # Rejeição epistêmica explícita com códigos obrigatórios é aceita como registro de rejeição
    properly_rejected = _make_valid_record(
        claimed_class="PHYSICAL_EMPIRICAL_MEASUREMENT",
        data_origin="simulation",
        epistemic_category="MODEL",
        verdict="REJECT_EPISTEMIC_MISCLASSIFICATION",
        violation_codes=[
            "SYNTHETIC_CLAIMED_AS_PHYSICAL",
            "NON_EMPIRICAL_CATEGORY_AS_PHYSICAL",
        ],
    )
    _require(
        _validate_record(schema, properly_rejected) == [],
        "Falha de asserção de contrato: _validate_record(schema, properly_rejected) == []",
    )


def test_physical_violation_cannot_produce_pass_verdict() -> None:
    schema = _load_schema()
    record = _make_valid_record()
    record["physical_bounds_check"]["conservation_laws_satisfied"] = False
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_non_pass_verdict_without_violation_codes_fails_closed() -> None:
    schema = _load_schema()
    record = _make_valid_record(verdict="REJECT_PHYSICAL_VIOLATION", violation_codes=[])
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_silent_outlier_deletion_or_sample_inflation_fails_closed() -> None:
    schema = _load_schema()

    silent_drop = _make_valid_record()
    silent_drop["statistical_integrity"]["silent_outlier_deletion_allowed"] = True
    _require(
        _validate_record(schema, silent_drop),
        "Falha de asserção de contrato: _validate_record(schema, silent_drop)",
    )

    inflated = _make_valid_record()
    inflated["statistical_integrity"]["retained_sample_count"] = 250
    _require(
        _validate_record(schema, inflated),
        "Falha de asserção de contrato: _validate_record(schema, inflated)",
    )


def test_self_audit_and_aaca_auditor_fail_closed() -> None:
    schema = _load_schema()

    self_audit = _make_valid_record()
    self_audit["auditor_separation"]["semantic_auditor_entity_id"] = self_audit[
        "auditor_separation"
    ]["producer_entity_id"]
    _require(
        _validate_record(schema, self_audit),
        "Falha de asserção de contrato: _validate_record(schema, self_audit)",
    )

    aaca_audit = _make_valid_record()
    aaca_audit["auditor_separation"]["semantic_auditor_entity_id"] = "arkhe-aaca-semantic"
    _require(
        _validate_record(schema, aaca_audit),
        "Falha de asserção de contrato: _validate_record(schema, aaca_audit)",
    )


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
        ("self_verification_allowed", True),
    ],
)
def test_phase0_locks_cannot_be_weakened(field: str, bad_value: Any) -> None:
    schema = _load_schema()
    record = copy.deepcopy(_make_valid_record())
    record[field] = bad_value
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_fallback_unique_items_violation_codes_and_conservation_laws_fail_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercita explicitamente o ramo fallback stdlib para uniqueItems em violation_codes e conservation_laws_checked."""
    monkeypatch.setattr(sys.modules[__name__], "Draft202012Validator", None)
    schema = _load_schema()

    valid = _make_valid_record()
    _require(
        _validate_record(schema, valid) == [],
        "Falha de asserção de contrato: _validate_record(schema, valid) == []",
    )

    dup_violations = _make_valid_record(
        verdict="REJECT_PHYSICAL_VIOLATION",
        violation_codes=["CONSERVATION_LAW_VIOLATED", "CONSERVATION_LAW_VIOLATED"],
    )
    err_vc = _validate_record(schema, dup_violations)
    _require(
        any("$.violation_codes" in err and "uniqueItems: true" in err for err in err_vc),
        f"FAIL_CLOSED: fallback deveria rejeitar violation_codes duplicados; erros={err_vc}",
    )

    dup_laws = _make_valid_record()
    dup_laws["physical_bounds_check"]["conservation_laws_checked"] = [
        "ENERGY_CONSERVATION",
        "ENERGY_CONSERVATION",
    ]
    err_clc = _validate_record(schema, dup_laws)
    _require(
        any(
            "$.physical_bounds_check.conservation_laws_checked" in err
            and "uniqueItems: true" in err
            for err in err_clc
        ),
        f"FAIL_CLOSED: fallback deveria rejeitar conservation_laws_checked duplicados; erros={err_clc}",
    )
