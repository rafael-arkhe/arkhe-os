"""Suíte consumidora fail-closed para ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.

Cobre explicitamente os vetores DT-T001..DT-T012 em modo fail-closed (imune a `-O`):
- DT-T001: estrutura fechada do schema e registros positivos (AOS-PROVENANCE-001 v0.1 e v0.4);
- DT-T002: bloqueio de promoção prematura das travas de Fase 0;
- DT-T003: bloqueio de `handshake_state=SYNCED_READONLY` durante `SPECIFIED_DRAFT` (Fase 0);
- DT-T004: bloqueio de promoção de simulação a evidência física;
- DT-T005: bloqueio de atuação física direta e autoridade por telemetria;
- DT-T006: bloqueio de dependência de runtime AGI para fail-safe e override de E-stop físico;
- DT-T007: bloqueio de atenuação das ações fail-closed de deriva, lease e calibração;
- DT-T008: rejeição relacional de deriva acima da tolerância e janela de lease invertida;
- DT-T009: bloqueio de escalada de autoridade por AACA/AGI.go e autoverificação;
- DT-T010: rejeição de data RFC 3339 inválida e propriedades adicionais não declaradas;
- DT-T011: composição somente leitura com AOS-PROVENANCE-001 (v0.1/v0.4 e `$ref` adulterado);
- DT-T012: falha fechada em schema ausente e descoberta automática por `contracts-guard.yml`.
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
    import jsonschema
    from referencing import Registry, Resource
except ImportError:  # pragma: no cover - fallback stdlib quando jsonschema não estiver instalado
    jsonschema = None  # type: ignore[assignment]
    Registry = None  # type: ignore[assignment,misc]
    Resource = None  # type: ignore[assignment,misc]

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_TEST_CASES: tuple[str, ...] = tuple(f"DT-T{idx:03d}" for idx in range(1, 13))


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _json_equal(left: Any, right: Any) -> bool:
    if isinstance(left, bool) or isinstance(right, bool):
        return isinstance(left, bool) and isinstance(right, bool) and left is right
    if isinstance(left, (int, float)) and isinstance(right, (int, float)):
        return left == right
    if type(left) is not type(right):
        return False
    if isinstance(left, list):
        return len(left) == len(right) and all(
            _json_equal(a, b) for a, b in zip(left, right, strict=True)
        )
    if isinstance(left, dict):
        if set(left.keys()) != set(right.keys()):
            return False
        return all(_json_equal(left[k], right[k]) for k in left)
    return bool(left == right)


def _matches_json_type(value: Any, expected_type: str) -> bool:
    if expected_type == "null":
        return value is None
    if expected_type == "boolean":
        return isinstance(value, bool)
    if expected_type == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected_type == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected_type == "string":
        return isinstance(value, str)
    if expected_type == "array":
        return isinstance(value, list)
    if expected_type == "object":
        return isinstance(value, dict)
    return False


def _resolve_json_pointer(root_schema: dict[str, Any], pointer: str) -> dict[str, Any]:
    if not pointer.startswith("#/"):
        raise ValueError(f"FAIL_CLOSED: ponteiro JSON não suportado: {pointer!r}")
    current: Any = root_schema
    for raw_part in pointer[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(current, dict) or part not in current:
            raise ValueError(f"FAIL_CLOSED: referência local inexistente: {pointer!r}")
        current = current[part]
    if not isinstance(current, dict):
        raise ValueError(f"FAIL_CLOSED: alvo de referência não é objeto de schema: {pointer!r}")
    return current


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    if not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
    except ValueError:
        return None


def _ecma_pattern_to_python(pattern: str) -> str:
    """Converte âncora `$` não escapada fora de `[...]` em `\\Z` (paridade ECMA-262)."""
    out: list[str] = []
    in_char_class = False
    char_class_pos = 0
    escaped = False
    for ch in pattern:
        if escaped:
            out.append(ch)
            escaped = False
            if in_char_class:
                char_class_pos += 1
        elif ch == "\\":
            out.append(ch)
            escaped = True
        elif in_char_class:
            out.append(ch)
            if ch == "]" and char_class_pos > 0:
                in_char_class = False
            elif ch == "^" and char_class_pos == 0:
                pass
            else:
                char_class_pos += 1
        elif ch == "[":
            in_char_class = True
            char_class_pos = 0
            out.append(ch)
        elif ch == "$":
            out.append(r"\Z")
        else:
            out.append(ch)
    return "".join(out)


def evaluate_schema(
    instance: Any,
    subschema: dict[str, Any],
    *,
    root_schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
    path: str = "$",
) -> list[str]:
    """Avaliador JSON Schema Draft 2020-12 em Python stdlib (fail-closed)."""
    errors: list[str] = []

    if "$ref" in subschema:
        ref = subschema["$ref"]
        if not isinstance(ref, str):
            return [f"{path}: $ref inválido {ref!r}"]
        if ref.startswith("#/"):
            target = _resolve_json_pointer(root_schema, ref)
            errors.extend(
                evaluate_schema(
                    instance, target, root_schema=root_schema, registry=registry, path=path
                )
            )
        elif ref in registry:
            target_root = registry[ref]
            errors.extend(
                evaluate_schema(
                    instance, target_root, root_schema=target_root, registry=registry, path=path
                )
            )
        else:
            return [f"{path}: $ref externo não registrado em modo offline: {ref!r}"]

    if "type" in subschema:
        expected = subschema["type"]
        allowed_types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_json_type(instance, t) for t in allowed_types):
            errors.append(f"{path}: tipo inválido (esperado {expected!r})")
            return errors

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(f"{path}: valor divergente de const {subschema['const']!r}")

    if "enum" in subschema and not any(_json_equal(instance, c) for c in subschema["enum"]):
        errors.append(f"{path}: valor {instance!r} fora do enum permitido")

    if "not" in subschema:
        not_errors = evaluate_schema(
            instance, subschema["not"], root_schema=root_schema, registry=registry, path=path
        )
        if not not_errors:
            errors.append(f"{path}: valor {instance!r} proibido por restrição 'not'")

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength={subschema['minLength']}")
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength={subschema['maxLength']}")
        if (
            "pattern" in subschema
            and re.search(_ecma_pattern_to_python(subschema["pattern"]), instance) is None
        ):
            errors.append(f"{path}: string não satisfaz pattern {subschema['pattern']!r}")
        if subschema.get("format") == "date-time" and _parse_strict_rfc3339_utc(instance) is None:
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance!r} menor que minimum={subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance!r} maior que maximum={subschema['maximum']}")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz exclusiveMinimum="
                f"{subschema['exclusiveMinimum']}"
            )

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: lista com menos itens que {subschema['minItems']}")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: lista com mais itens que {subschema['maxItems']}")
        if "items" in subschema and isinstance(subschema["items"], dict):
            for idx, item in enumerate(instance):
                errors.extend(
                    evaluate_schema(
                        item,
                        subschema["items"],
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}[{idx}]",
                    )
                )

    if isinstance(instance, dict):
        for req_key in subschema.get("required", ()):
            if req_key not in instance:
                errors.append(f"{path}: propriedade obrigatória ausente: {req_key!r}")
        properties = subschema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                errors.extend(
                    evaluate_schema(
                        value,
                        properties[key],
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}.{key}",
                    )
                )
            elif subschema.get("additionalProperties") is False:
                errors.append(f"{path}: propriedade adicional proibida: {key!r}")

    if "oneOf" in subschema:
        matches = sum(
            1
            for branch in subschema["oneOf"]
            if not evaluate_schema(
                instance, branch, root_schema=root_schema, registry=registry, path=path
            )
        )
        if matches != 1:
            errors.append(f"{path}: esperado exatamente 1 casamento em oneOf, obtidos {matches}")

    if "allOf" in subschema:
        for idx, branch in enumerate(subschema["allOf"]):
            errors.extend(
                evaluate_schema(
                    instance,
                    branch,
                    root_schema=root_schema,
                    registry=registry,
                    path=f"{path}<allOf[{idx}]>",
                )
            )

    if "if" in subschema:
        if_errors = evaluate_schema(
            instance, subschema["if"], root_schema=root_schema, registry=registry, path=path
        )
        if not if_errors and "then" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["then"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )
        elif if_errors and "else" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["else"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    return errors


def _validate_with_jsonschema_if_available(
    instance: dict[str, Any],
    schema: dict[str, Any],
    registry_map: dict[str, dict[str, Any]],
) -> list[str] | None:
    if jsonschema is None or Registry is None or Resource is None:
        return None
    resources = [(uri, Resource.from_contents(doc)) for uri, doc in registry_map.items()]
    ref_registry = Registry().with_resources(resources)
    format_checker = jsonschema.FormatChecker()

    @format_checker.checks("date-time")
    def _check_date_time(value: object) -> bool:
        return isinstance(value, str) and _parse_strict_rfc3339_utc(value) is not None

    validator = jsonschema.Draft202012Validator(
        schema,
        registry=ref_registry,
        format_checker=format_checker,
    )
    return [err.message for err in validator.iter_errors(instance)]


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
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


def validate_cross_field_invariants(record: dict[str, Any]) -> list[str]:
    """Valida invariantes relacionais (janela de lease, deriva e independência de papéis)."""
    errors: list[str] = []
    guard = record.get("sync_and_drift_guard", {})
    if isinstance(guard, dict):
        issued = guard.get("lease_issued_at_utc")
        expires = guard.get("lease_expires_at_utc")
        if isinstance(issued, str) and isinstance(expires, str):
            dt_issued = _parse_strict_rfc3339_utc(issued)
            dt_expires = _parse_strict_rfc3339_utc(expires)
            if dt_issued is not None and dt_expires is not None and dt_expires <= dt_issued:
                errors.append(
                    "sync_and_drift_guard: lease_expires_at_utc deve ser posterior a lease_issued_at_utc"
                )

        max_drift = guard.get("max_drift_tolerance_sigma")
        obs_drift = guard.get("observed_drift_sigma")
        state = guard.get("handshake_state")
        if (
            isinstance(max_drift, (int, float))
            and not isinstance(max_drift, bool)
            and isinstance(obs_drift, (int, float))
            and not isinstance(obs_drift, bool)
            and obs_drift > max_drift
            and state not in ("DRIFT_HOLD", "INDETERMINATE")
        ):
            errors.append(
                "sync_and_drift_guard: observed_drift_sigma > max_drift_tolerance_sigma exige "
                "handshake_state em {DRIFT_HOLD, INDETERMINATE}"
            )

    auth = record.get("authority_boundary", {})
    if isinstance(auth, dict) and auth.get("operator_entity_id") == auth.get(
        "independent_verifier_entity_id"
    ):
        errors.append(
            "authority_boundary: independent_verifier_entity_id deve diferir de operator_entity_id"
        )

    prov = record.get("provenance", {})
    if (
        isinstance(prov, dict)
        and prov.get("schema_version") == "aos.ucf.provenance.v0.1"
        and prov.get("executor_identity_ref") == prov.get("independent_verifier_identity_ref")
    ):
        errors.append(
            "provenance: independent_verifier_identity_ref deve diferir de executor_identity_ref"
        )

    return errors


def _load_schema_and_registry(
    schema_path: Path | None = None,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    target_schema = schema_path or (REPO_ROOT / SCHEMA_REL_PATH)
    provenance_path = REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH
    if not target_schema.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: schema ausente em {target_schema}")
    if not provenance_path.is_file():
        raise FileNotFoundError(f"FAIL_CLOSED: AOS-PROVENANCE-001 ausente em {provenance_path}")
    schema = json.loads(target_schema.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    registry = {
        schema["$id"]: schema,
        provenance_schema["$id"]: provenance_schema,
    }
    return schema, registry


def _evaluate_both(
    instance: dict[str, Any],
    schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
) -> list[str]:
    stdlib_errors = evaluate_schema(instance, schema, root_schema=schema, registry=registry)
    js_errors = _validate_with_jsonschema_if_available(instance, schema, registry)
    if js_errors is not None:
        _require(
            bool(stdlib_errors) == bool(js_errors),
            f"Divergência entre stdlib ({stdlib_errors}) e jsonschema ({js_errors})",
        )
    return stdlib_errors


def _valid_provenance_v01() -> dict[str, Any]:
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-dt-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "hwrd-twin-sync-daemon-01",
        "independent_verifier_identity_ref": "hwrd-twin-auditor-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R3",
        "recorded_at_utc": "2026-12-30T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-dt-0002",
        "artifact_digest": "blake3:" + "a" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGITAL_TWIN_MODEL_DIGEST_INTACT"],
            "excluded_claims": ["PHYSICAL_ACTUATION_PROHIBITED"],
            "trust_anchor_ref": "arkhe-hwrd-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_digital_twin_handshake_record(
    *, provenance: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_rd.digital_twin_handshake.v0.1",
        "contract_id": "ARKHE-HARDWARE-DIGITAL-TWIN-HANDSHAKE-v0.1",
        "handshake_id": "hwrd-dt-2026-0001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "phase0_locks": {
            "DIGITAL_TWIN_HANDSHAKE": "SPECIFIED_DRAFT",
            "LAB_ENERGIZATION": "NOT_AUTHORIZED",
            "PHYSICAL_TESTS": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "authority_eligible": False,
        },
        "twin_identity": {
            "twin_model_id": "twin-h03-thermal-fem",
            "twin_model_version": "v0.1.0-draft",
            "twin_model_digest": "sha256:" + "3" * 64,
            "target_hardware_domain": "H03",
            "physical_asset_id": "bench-power-stage-01",
            "calibration_evidence_ref": "hwrd-cal-2026-0001",
            "calibration_evidence_digest": "blake3:" + "4" * 64,
        },
        "epistemic_boundary": {
            "simulation_promotes_to_physical_evidence": False,
            "twin_can_actuate_physical_hardware": False,
            "telemetry_grants_authority": False,
            "agi_runtime_required_for_failsafe": False,
            "physical_estop_override_allowed": False,
        },
        "sync_and_drift_guard": {
            "handshake_state": "SPECIFIED_ONLY",
            "lease_issued_at_utc": "2026-12-30T10:00:00Z",
            "lease_expires_at_utc": "2026-12-30T11:00:00Z",
            "max_drift_tolerance_sigma": 2.0,
            "observed_drift_sigma": 0.4,
            "on_drift_breach_action": "FAIL_CLOSED_HOLD",
            "on_lease_expiry_action": "FAIL_CLOSED_HALT",
            "on_calibration_expiry_action": "FAIL_CLOSED_HOLD",
        },
        "authority_boundary": {
            "approving_authority": "ActionGate",
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_authorize_handshake": False,
            "operator_entity_id": "arkhe-twin-operator-01",
            "independent_verifier_entity_id": "external-metrology-verifier-09",
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "architecture_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json"
            ),
            "calibration_evidence_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-CALIBRATION-EVIDENCE-CONTRACT-v0.1.schema.json"
            ),
            "hw_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json",
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def test_dt_t001_schema_structure_and_positive_records() -> None:
    """DT-T001: valida meta-schema, fechamento de objetos e registros positivos v0.1 e v0.4."""
    schema, registry = _load_schema_and_registry()
    _require(schema.get("$schema") == EXPECTED_DRAFT, "$schema deve ser Draft 2020-12")
    _require(schema.get("$id") == EXPECTED_SCHEMA_ID, "$id divergente")
    _require(
        tuple(schema["x-arkhe-contract"]["test_cases"]) == EXPECTED_TEST_CASES,
        "x-arkhe-contract.test_cases deve cobrir DT-T001..DT-T012",
    )
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)

    closure_errors: list[str] = []
    _check_closed_objects(schema, "$", closure_errors)
    _require(not closure_errors, f"Objetos abertos encontrados: {closure_errors}")

    for prov in (_valid_provenance_v01(), _valid_provenance_v04()):
        rec = _valid_digital_twin_handshake_record(provenance=prov)
        _require(_evaluate_both(rec, schema, registry) == [], "Registro positivo deveria passar")
        _require(
            validate_cross_field_invariants(rec) == [],
            "Invariantes relacionais do registro positivo deveriam passar",
        )


def test_dt_t002_phase0_locks_reject_premature_promotion() -> None:
    """DT-T002: rejeita fail-closed promoção prematura de qualquer trava de Fase 0."""
    schema, registry = _load_schema_and_registry()
    mutations: tuple[tuple[str, Any], ...] = (
        ("DIGITAL_TWIN_HANDSHAKE", "AUTHORIZED"),
        ("DIGITAL_TWIN_HANDSHAKE", "NOT_AUTHORIZED"),
        ("DIGITAL_TWIN_HANDSHAKE", "FROZEN"),
        ("LAB_ENERGIZATION", "AUTHORIZED"),
        ("PHYSICAL_TESTS", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
    )
    for key, value in mutations:
        rec = _valid_digital_twin_handshake_record()
        rec["phase0_locks"][key] = value
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: promoção prematura {key}={value!r} deveria falhar",
        )


def test_dt_t003_synced_readonly_blocked_in_specified_draft_phase0() -> None:
    """DT-T003: bloqueia handshake_state=SYNCED_READONLY enquanto epistemic_status=SPECIFIED_DRAFT."""
    schema, registry = _load_schema_and_registry()
    rec = _valid_digital_twin_handshake_record()
    rec["sync_and_drift_guard"]["handshake_state"] = "SYNCED_READONLY"
    _require(
        bool(_evaluate_both(rec, schema, registry)),
        "FAIL_CLOSED: SYNCED_READONLY não é permitido na Fase 0 (SPECIFIED_DRAFT)",
    )


def test_dt_t004_simulation_promotion_to_physical_evidence_blocked() -> None:
    """DT-T004: bloqueia promoção silenciosa de saída do gêmeo digital a evidência física."""
    schema, registry = _load_schema_and_registry()
    rec = _valid_digital_twin_handshake_record()
    rec["epistemic_boundary"]["simulation_promotes_to_physical_evidence"] = True
    _require(
        bool(_evaluate_both(rec, schema, registry)),
        "FAIL_CLOSED: simulation_promotes_to_physical_evidence=True deveria falhar",
    )


def test_dt_t005_physical_actuation_and_telemetry_authority_blocked() -> None:
    """DT-T005: bloqueia atuação física direta pelo gêmeo digital e autoridade por telemetria."""
    schema, registry = _load_schema_and_registry()
    for field in ("twin_can_actuate_physical_hardware", "telemetry_grants_authority"):
        rec = _valid_digital_twin_handshake_record()
        rec["epistemic_boundary"][field] = True
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: {field}=True deveria falhar",
        )


def test_dt_t006_agi_dependency_and_physical_estop_override_blocked() -> None:
    """DT-T006: bloqueia dependência de runtime AGI para fail-safe e override de E-stop físico."""
    schema, registry = _load_schema_and_registry()
    for field in ("agi_runtime_required_for_failsafe", "physical_estop_override_allowed"):
        rec = _valid_digital_twin_handshake_record()
        rec["epistemic_boundary"][field] = True
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: {field}=True deveria falhar",
        )


def test_dt_t007_weakened_drift_lease_or_calibration_actions_blocked() -> None:
    """DT-T007: rejeita atenuação de on_drift_breach_action, on_lease_expiry_action e on_calibration_expiry_action."""
    schema, registry = _load_schema_and_registry()
    mutations: tuple[tuple[str, str], ...] = (
        ("on_drift_breach_action", "WARN_ONLY"),
        ("on_lease_expiry_action", "CONTINUE"),
        ("on_calibration_expiry_action", "IGNORE"),
    )
    for field, value in mutations:
        rec = _valid_digital_twin_handshake_record()
        rec["sync_and_drift_guard"][field] = value
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: {field}={value!r} deveria ser rejeitado",
        )


def test_dt_t008_drift_breach_and_inverted_lease_window_rejected() -> None:
    """DT-T008: deriva acima da tolerância fora de DRIFT_HOLD/INDETERMINATE e lease invertido falham."""
    rec_drift = _valid_digital_twin_handshake_record()
    rec_drift["sync_and_drift_guard"]["observed_drift_sigma"] = 2.5
    rec_drift["sync_and_drift_guard"]["max_drift_tolerance_sigma"] = 2.0
    rec_drift["sync_and_drift_guard"]["handshake_state"] = "SPECIFIED_ONLY"
    _require(
        bool(validate_cross_field_invariants(rec_drift)),
        "FAIL_CLOSED: deriva acima da tolerância deveria exigir DRIFT_HOLD ou INDETERMINATE",
    )

    rec_lease = _valid_digital_twin_handshake_record()
    rec_lease["sync_and_drift_guard"]["lease_issued_at_utc"] = "2026-12-30T12:00:00Z"
    rec_lease["sync_and_drift_guard"]["lease_expires_at_utc"] = "2026-12-30T11:59:00Z"
    _require(
        bool(validate_cross_field_invariants(rec_lease)),
        "FAIL_CLOSED: janela de lease invertida deveria falhar",
    )


def test_dt_t009_aaca_authority_escalation_and_self_verification_blocked() -> None:
    """DT-T009: bloqueia escalada de AACA/AGI.go e autoverificação (operador == verificador)."""
    schema, registry = _load_schema_and_registry()
    cases: list[dict[str, Any]] = []

    r1 = _valid_digital_twin_handshake_record()
    r1["authority_boundary"]["aaca_can_authorize_handshake"] = True
    cases.append(r1)

    r2 = _valid_digital_twin_handshake_record()
    r2["authority_boundary"]["approving_authority"] = "AACA"
    cases.append(r2)

    r3 = _valid_digital_twin_handshake_record()
    r3["authority_boundary"]["independent_verifier_entity_id"] = "AACA"
    cases.append(r3)

    r4 = _valid_digital_twin_handshake_record()
    r4["authority_boundary"]["independent_verifier_entity_id"] = "AGI.go"
    cases.append(r4)

    for idx, rec in enumerate(cases, start=1):
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: escalada de autoridade caso #{idx} deveria falhar",
        )

    rec_self = _valid_digital_twin_handshake_record()
    rec_self["authority_boundary"]["independent_verifier_entity_id"] = rec_self[
        "authority_boundary"
    ]["operator_entity_id"]
    _require(
        bool(validate_cross_field_invariants(rec_self)),
        "FAIL_CLOSED: operador igual ao verificador independente deveria falhar",
    )


def test_dt_t010_invalid_rfc3339_date_and_additional_properties_rejected() -> None:
    """DT-T010: rejeita data RFC 3339 inválida e propriedades adicionais não declaradas."""
    schema, registry = _load_schema_and_registry()
    rec_date = _valid_digital_twin_handshake_record()
    rec_date["sync_and_drift_guard"]["lease_issued_at_utc"] = "2026-02-30T10:00:00Z"
    _require(
        bool(_evaluate_both(rec_date, schema, registry)),
        "FAIL_CLOSED: data calendárica inválida deveria falhar",
    )

    rec_extra = _valid_digital_twin_handshake_record()
    rec_extra["sync_and_drift_guard"]["bypass_drift_check"] = True
    _require(
        bool(_evaluate_both(rec_extra, schema, registry)),
        "FAIL_CLOSED: propriedade adicional em sync_and_drift_guard deveria falhar",
    )


def test_dt_t011_provenance_readonly_composition_and_tampered_ref() -> None:
    """DT-T011: valida composição somente leitura com AOS-PROVENANCE-001 e rejeita adulterações."""
    schema, registry = _load_schema_and_registry()

    rec_self_ver = _valid_digital_twin_handshake_record(provenance=_valid_provenance_v01())
    rec_self_ver["provenance"]["self_verification_allowed"] = True
    _require(
        bool(_evaluate_both(rec_self_ver, schema, registry)),
        "FAIL_CLOSED: self_verification_allowed=True em AOS-PROVENANCE-001 deveria falhar",
    )

    rec_trust = _valid_digital_twin_handshake_record(provenance=_valid_provenance_v04())
    rec_trust["provenance"]["scope_of_assertion"]["integrity_implies_trust"] = True
    _require(
        bool(_evaluate_both(rec_trust, schema, registry)),
        "FAIL_CLOSED: integrity_implies_trust=True em AOS-PROVENANCE-001 deveria falhar",
    )

    tampered = copy.deepcopy(schema)
    tampered["properties"]["provenance"]["$ref"] = (
        "https://example.invalid/tampered/AOS-PROVENANCE-001.schema.json"
    )
    errors = evaluate_schema(
        _valid_digital_twin_handshake_record(), tampered, root_schema=tampered, registry=registry
    )
    _require(
        any("$ref externo não registrado" in err for err in errors),
        "FAIL_CLOSED: $ref adulterado de AOS-PROVENANCE-001 deveria falhar",
    )


def test_dt_t012_missing_schema_fails_closed_and_workflow_discovers_suite(tmp_path: Path) -> None:
    """DT-T012: ausência do schema falha fechado e contracts-guard.yml descobre esta suíte."""
    with pytest.raises(FileNotFoundError, match="FAIL_CLOSED"):
        _load_schema_and_registry(tmp_path / "nao_existe.schema.json")

    workflow = (REPO_ROOT / WORKFLOW_REL_PATH).read_text(encoding="utf-8")
    _require(
        "test_*contract*.py" in workflow,
        "contracts-guard.yml deve descobrir test_*contract*.py",
    )
    matched = sorted(p.name for p in (REPO_ROOT / "tests").glob("test_*contract*.py"))
    _require(
        Path(__file__).name in matched,
        f"{Path(__file__).name} deve ser descoberto por test_*contract*.py",
    )
