"""Suíte consumidora fail-closed para ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json`
(executado por `.github/workflows/contracts-guard.yml`), garantindo:
- máquina de estados fechada de 8 estados sem pulos silenciosos (*no silent skip*);
- estado terminal irreversível `REJECTED_FAIL_CLOSED`;
- reentrada a partir de `QUARANTINED` exclusivamente via `CAPTURED_RAW` (nunca salto direto para
  `INDEPENDENTLY_ACCEPTED`);
- exigência de todos os portões satisfeitos e `blocking_codes == []` para `INDEPENDENTLY_ACCEPTED`,
  e `blocking_codes` não vazio para `QUARANTINED`/`REJECTED_FAIL_CLOSED`;
- proibição de autoverificação (`ingestor_entity_id != independent_verifier_entity_id`), bloqueio
  de `AACA` e travas de Fase 0.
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
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1.schema.json"
)

ALLOWED_TRANSITIONS: dict[str, set[str]] = {
    "CAPTURED_RAW": {"CUSTODY_SEALED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "CUSTODY_SEALED": {"SIGNATURE_ATTESTED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "SIGNATURE_ATTESTED": {"CALIBRATION_VERIFIED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "CALIBRATION_VERIFIED": {"SEMANTICALLY_VALIDATED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "SEMANTICALLY_VALIDATED": {"INDEPENDENTLY_ACCEPTED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "INDEPENDENTLY_ACCEPTED": {"INDEPENDENTLY_ACCEPTED", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "QUARANTINED": {"CAPTURED_RAW", "QUARANTINED", "REJECTED_FAIL_CLOSED"},
    "REJECTED_FAIL_CLOSED": {"REJECTED_FAIL_CLOSED"},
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
            "silent_skip_allowed",
        ):
            expected = schema["properties"][const_key]["const"]
            if record.get(const_key) != expected:
                errors.append(f"$.{const_key}: divergente de const {expected!r}")
        from_s = record.get("from_state")
        to_s = record.get("to_state")
        if from_s not in ALLOWED_TRANSITIONS or to_s not in ALLOWED_TRANSITIONS[from_s]:
            errors.append(f"$: transição proibida {from_s!r} -> {to_s!r}")
        gs = record.get("gate_status", {})
        bc = record.get("blocking_codes", [])
        if isinstance(bc, list) and len(bc) != len(set(bc)):
            errors.append("$.blocking_codes: itens duplicados proibidos")
        if to_s == "INDEPENDENTLY_ACCEPTED":
            if not all(
                gs.get(k) is True
                for k in (
                    "raw_digest_locked",
                    "custody_chain_continuous",
                    "signature_and_attestation_verified",
                    "calibration_profile_verified",
                    "semantic_validation_passed",
                    "independent_verifier_disjoint",
                )
            ):
                errors.append("$.gate_status: todos os portões são obrigatórios para aceitação")
            if bc:
                errors.append("$.blocking_codes: deve ser vazio em INDEPENDENTLY_ACCEPTED")
        if to_s in {"QUARANTINED", "REJECTED_FAIL_CLOSED"} and not bc:
            errors.append("$.blocking_codes: obrigatório em QUARANTINED/REJECTED_FAIL_CLOSED")
        if isinstance(bc, list) and len(bc) != len(set(bc)):
            errors.append("$.blocking_codes: itens duplicados proibidos (uniqueItems: true)")
        sep = record.get("actor_separation", {})
        if re.search(
            r"(^|[^A-Za-z0-9])[Aa][Aa][Cc][Aa]($|[^A-Za-z0-9])",
            str(sep.get("independent_verifier_entity_id", "")),
        ):
            errors.append("$.actor_separation.independent_verifier_entity_id proíbe AACA")

    if _parse_strict_rfc3339_utc(record.get("recorded_at_utc", "")) is None:
        errors.append("$.recorded_at_utc: RFC 3339 UTC estrito inválido")

    sep = record.get("actor_separation", {})
    if sep.get("ingestor_entity_id") == sep.get("independent_verifier_entity_id"):
        errors.append(
            "$.actor_separation: autoverificação proibida "
            "(ingestor_entity_id == independent_verifier_entity_id)"
        )

    if record.get("from_state") != record.get("to_state") and record.get(
        "previous_transition_digest"
    ) == record.get("current_transition_digest"):
        errors.append(
            "$: previous_transition_digest não pode igualar current_transition_digest em mudança"
        )

    return errors


def _make_transition(
    from_state: str,
    to_state: str,
    *,
    gates: dict[str, bool] | None = None,
    blocking_codes: list[str] | None = None,
) -> dict[str, Any]:
    default_gates = {
        "raw_digest_locked": True,
        "custody_chain_continuous": True,
        "signature_and_attestation_verified": True,
        "calibration_profile_verified": True,
        "semantic_validation_passed": True,
        "independent_verifier_disjoint": True,
    }
    if gates is not None:
        default_gates.update(gates)
    return {
        "schema_version": "arkhe.hardware.ingestion_state_machine.v0.1",
        "contract_id": "ARKHE-HARDWARE-INGESTION-STATE-MACHINE-v0.1",
        "transition_id": f"hism-txn-{from_state.lower()}-to-{to_state.lower()}",
        "ingestion_batch_id": "batch-h02-2026-001",
        "domain_id": "H02",
        "from_state": from_state,
        "to_state": to_state,
        "transition_sequence_index": 2,
        "IMPLEMENTATION": "NOT_AUTHORIZED",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "FREEZE": "NOT_AUTHORIZED",
        "authority_eligible": False,
        "self_verification_allowed": False,
        "silent_skip_allowed": False,
        "raw_payload_digest": "sha256:" + "1" * 64,
        "previous_transition_digest": "sha256:" + "2" * 64,
        "current_transition_digest": "sha256:" + "3" * 64,
        "gate_status": default_gates,
        "actor_separation": {
            "ingestor_entity_id": "arkhe-bench-ingestor-01",
            "independent_verifier_entity_id": "accredited-verifier-lab-09",
            "disjoint_actors_rule": "ingestor_entity_id != independent_verifier_entity_id",
        },
        "blocking_codes": blocking_codes if blocking_codes is not None else [],
        "transition_reason": f"Transição normativa auditada de {from_state} para {to_state}.",
        "recorded_at_utc": "2026-02-01T14:00:00Z",
        "immutable_contract_refs": {
            "domains_maturity_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-DOMAINS-MATURITY-v0.1.schema.json"
            ),
            "calibration_profiles_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
            ),
            "signature_attestation_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-SIGNATURE-AND-ATTESTATION-CONTRACT-v0.1.schema.json"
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
    _require(
        len(schema["x-arkhe-contract"]["states"]) == 8,
        'Falha de asserção de contrato: len(schema["x-arkhe-contract"]["states"]) == 8',
    )
    if Draft202012Validator is not None:
        Draft202012Validator.check_schema(schema)


@pytest.mark.parametrize(
    ("from_state", "to_state", "blocking"),
    [
        ("CAPTURED_RAW", "CUSTODY_SEALED", []),
        ("CUSTODY_SEALED", "SIGNATURE_ATTESTED", []),
        ("SIGNATURE_ATTESTED", "CALIBRATION_VERIFIED", []),
        ("CALIBRATION_VERIFIED", "SEMANTICALLY_VALIDATED", []),
        ("SEMANTICALLY_VALIDATED", "INDEPENDENTLY_ACCEPTED", []),
        ("CALIBRATION_VERIFIED", "QUARANTINED", ["CALIBRATION_EXPIRED"]),
        ("QUARANTINED", "CAPTURED_RAW", []),
        ("QUARANTINED", "REJECTED_FAIL_CLOSED", ["TAMPER_SEAL_COMPROMISED"]),
        ("INDEPENDENTLY_ACCEPTED", "QUARANTINED", ["POST_HOC_CERTIFICATE_REVOKED"]),
    ],
)
def test_valid_monotonic_and_containment_transitions_pass(
    from_state: str, to_state: str, blocking: list[str]
) -> None:
    schema = _load_schema()
    record = _make_transition(from_state, to_state, blocking_codes=blocking)
    _require(
        _validate_record(schema, record) == [],
        "Falha de asserção de contrato: _validate_record(schema, record) == []",
    )


@pytest.mark.parametrize(
    ("from_state", "to_state"),
    [
        ("CAPTURED_RAW", "SIGNATURE_ATTESTED"),
        ("CAPTURED_RAW", "INDEPENDENTLY_ACCEPTED"),
        ("CUSTODY_SEALED", "CALIBRATION_VERIFIED"),
        ("SIGNATURE_ATTESTED", "SEMANTICALLY_VALIDATED"),
        ("CALIBRATION_VERIFIED", "INDEPENDENTLY_ACCEPTED"),
        ("QUARANTINED", "INDEPENDENTLY_ACCEPTED"),
        ("QUARANTINED", "CALIBRATION_VERIFIED"),
        ("REJECTED_FAIL_CLOSED", "CAPTURED_RAW"),
        ("REJECTED_FAIL_CLOSED", "QUARANTINED"),
        ("REJECTED_FAIL_CLOSED", "INDEPENDENTLY_ACCEPTED"),
    ],
)
def test_silent_skip_and_terminal_escape_fail_closed(from_state: str, to_state: str) -> None:
    schema = _load_schema()
    record = _make_transition(from_state, to_state)
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_acceptance_without_all_gates_or_with_blocking_codes_fails_closed() -> None:
    schema = _load_schema()

    missing_cal = _make_transition(
        "SEMANTICALLY_VALIDATED",
        "INDEPENDENTLY_ACCEPTED",
        gates={"calibration_profile_verified": False},
    )
    _require(
        _validate_record(schema, missing_cal),
        "Falha de asserção de contrato: _validate_record(schema, missing_cal)",
    )

    with_blocker = _make_transition(
        "SEMANTICALLY_VALIDATED",
        "INDEPENDENTLY_ACCEPTED",
        blocking_codes=["CALIBRATION_EXPIRED"],
    )
    _require(
        _validate_record(schema, with_blocker),
        "Falha de asserção de contrato: _validate_record(schema, with_blocker)",
    )


def test_quarantine_and_reject_without_blocking_codes_fail_closed() -> None:
    schema = _load_schema()
    q_rec = _make_transition("SIGNATURE_ATTESTED", "QUARANTINED", blocking_codes=[])
    r_rec = _make_transition("SIGNATURE_ATTESTED", "REJECTED_FAIL_CLOSED", blocking_codes=[])
    _require(
        _validate_record(schema, q_rec),
        "Falha de asserção de contrato: _validate_record(schema, q_rec)",
    )
    _require(
        _validate_record(schema, r_rec),
        "Falha de asserção de contrato: _validate_record(schema, r_rec)",
    )


def test_self_verification_and_aaca_verifier_fail_closed() -> None:
    schema = _load_schema()

    self_ver = _make_transition("SEMANTICALLY_VALIDATED", "INDEPENDENTLY_ACCEPTED")
    self_ver["actor_separation"]["independent_verifier_entity_id"] = self_ver["actor_separation"][
        "ingestor_entity_id"
    ]
    _require(
        _validate_record(schema, self_ver),
        "Falha de asserção de contrato: _validate_record(schema, self_ver)",
    )

    aaca_ver = _make_transition("SEMANTICALLY_VALIDATED", "INDEPENDENTLY_ACCEPTED")
    aaca_ver["actor_separation"]["independent_verifier_entity_id"] = "aaca-auto-verifier"
    _require(
        _validate_record(schema, aaca_ver),
        "Falha de asserção de contrato: _validate_record(schema, aaca_ver)",
    )


@pytest.mark.parametrize(
    ("field", "bad_value"),
    [
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
        ("self_verification_allowed", True),
        ("silent_skip_allowed", True),
    ],
)
def test_phase0_locks_cannot_be_weakened(field: str, bad_value: Any) -> None:
    schema = _load_schema()
    record = copy.deepcopy(_make_transition("CAPTURED_RAW", "CUSTODY_SEALED"))
    record[field] = bad_value
    _require(
        _validate_record(schema, record),
        "Falha de asserção de contrato: _validate_record(schema, record)",
    )


def test_schema_missing_and_closed_objects_fail_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        _load_schema(tmp_path)

    schema = _load_schema()
    closed_errors: list[str] = []
    _check_closed_objects(schema, "$", closed_errors)
    _require(closed_errors == [], f"Objetos estruturais abertos encontrados: {closed_errors}")


def test_regression_replay_digest_duplicate_blockers_and_invalid_calendar_fail_closed() -> None:
    """Migrado do monólito: regressão de estado, anti-replay de digest, duplicatas e RFC 3339."""
    schema = _load_schema()

    # Regressões de pipeline fora de QUARANTINED -> CAPTURED_RAW falham fechado
    for src, dst in (
        ("SEMANTICALLY_VALIDATED", "CAPTURED_RAW"),
        ("CALIBRATION_VERIFIED", "CUSTODY_SEALED"),
        ("SIGNATURE_ATTESTED", "CAPTURED_RAW"),
    ):
        _require(
            _validate_record(schema, _make_transition(src, dst)),
            f"FAIL_CLOSED: regressão ilegal {src} -> {dst} deveria ser rejeitada",
        )

    # Anti-replay: mudança de estado com previous_transition_digest == current_transition_digest
    replay_rec = _make_transition("CAPTURED_RAW", "CUSTODY_SEALED")
    replay_rec["current_transition_digest"] = replay_rec["previous_transition_digest"]
    _require(
        _validate_record(schema, replay_rec),
        "FAIL_CLOSED: transição com digest repetido (replay) deveria ser rejeitada",
    )

    # Duplicata em blocking_codes falha fechado (uniqueItems: true)
    dup_blockers = _make_transition(
        "CALIBRATION_VERIFIED",
        "QUARANTINED",
        blocking_codes=["CALIBRATION_EXPIRED", "CALIBRATION_EXPIRED"],
    )
    _require(
        _validate_record(schema, dup_blockers),
        "FAIL_CLOSED: blocking_codes duplicados deveriam ser rejeitados",
    )

    # Data de calendário inválida (2026-02-30) falha fechado
    bad_date = _make_transition("CAPTURED_RAW", "CUSTODY_SEALED")
    bad_date["recorded_at_utc"] = "2026-02-30T14:00:00Z"
    _require(
        _validate_record(schema, bad_date),
        "FAIL_CLOSED: timestamp RFC 3339 com data inexistente deveria ser rejeitado",
    )


def test_fallback_unique_items_blocking_codes_fails_closed(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    """Exercita explicitamente o ramo fallback stdlib para uniqueItems em blocking_codes."""
    monkeypatch.setattr(sys.modules[__name__], "Draft202012Validator", None)
    schema = _load_schema()

    valid = _make_transition(
        "CALIBRATION_VERIFIED",
        "QUARANTINED",
        blocking_codes=["CALIBRATION_EXPIRED"],
    )
    _require(
        _validate_record(schema, valid) == [],
        "Falha de asserção de contrato: _validate_record(schema, valid) == []",
    )

    dup_blockers = _make_transition(
        "CALIBRATION_VERIFIED",
        "QUARANTINED",
        blocking_codes=["CALIBRATION_EXPIRED", "CALIBRATION_EXPIRED"],
    )
    errors = _validate_record(schema, dup_blockers)
    _require(
        any("$.blocking_codes" in err and "uniqueItems: true" in err for err in errors),
        f"FAIL_CLOSED: fallback deveria rejeitar blocking_codes duplicados; erros={errors}",
    )
