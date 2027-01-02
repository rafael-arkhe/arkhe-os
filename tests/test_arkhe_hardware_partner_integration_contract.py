"""Suíte consumidora fail-closed para ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.

Cobre explicitamente os vetores PI-T001..PI-T010 em modo fail-closed (imune a `-O`):
- PI-T001: estrutura fechada do schema e registros positivos (AOS-PROVENANCE-001 v0.1 e v0.4);
- PI-T002: bloqueio de promoção prematura das travas de Fase 0;
- PI-T003: bloqueio de participação de parceiro como validação independente e autocertificação;
- PI-T004: colisão relacional entre parceiro, patrocinador interno e verificador independente;
- PI-T005: bloqueio de escalada de autoridade por AACA e AGI.go;
- PI-T006: bloqueio de bypass de registro prévio de PI, NDA/escrow, exportação e segredos brutos;
- PI-T007: rejeição de data RFC 3339 inválida e janela de vigência invertida;
- PI-T008: fechamento estrito (`additionalProperties: false`) contra propriedades não declaradas;
- PI-T009: composição somente leitura com AOS-PROVENANCE-001 (v0.1/v0.4 e adulteração de `$ref`);
- PI-T010: falha fechada em schema ausente e descoberta automática por `contracts-guard.yml`.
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
SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json"
)
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
WORKFLOW_REL_PATH = Path(".github/workflows/contracts-guard.yml")

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
EXPECTED_TEST_CASES: tuple[str, ...] = tuple(f"PI-T{idx:03d}" for idx in range(1, 11))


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
    """Valida invariantes relacionais (independência de entidades e vigência contratual)."""
    errors: list[str] = []
    partner = record.get("partner_profile", {})
    boundary = record.get("independence_boundary", {})

    if isinstance(partner, dict) and isinstance(boundary, dict):
        partner_id = partner.get("partner_entity_id")
        verifier_id = boundary.get("independent_verifier_entity_id")
        sponsor_id = boundary.get("arkhe_sponsor_entity_id")
        if partner_id == verifier_id:
            errors.append(
                "independence_boundary: independent_verifier_entity_id deve diferir de partner_entity_id"
            )
        if sponsor_id == verifier_id:
            errors.append(
                "independence_boundary: independent_verifier_entity_id deve diferir de arkhe_sponsor_entity_id"
            )

        valid_from = partner.get("agreement_valid_from_utc")
        valid_until = partner.get("agreement_valid_until_utc")
        if isinstance(valid_from, str) and isinstance(valid_until, str):
            dt_from = _parse_strict_rfc3339_utc(valid_from)
            dt_until = _parse_strict_rfc3339_utc(valid_until)
            if dt_from is not None and dt_until is not None and dt_until <= dt_from:
                errors.append(
                    "partner_profile: agreement_valid_until_utc deve ser posterior a agreement_valid_from_utc"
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
        "provenance_record_id": "prov-hwrd-pi-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "hwrd-partner-bridge-01",
        "independent_verifier_identity_ref": "hwrd-independent-auditor-02",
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
        "provenance_record_id": "prov-hwrd-pi-0002",
        "artifact_digest": "blake3:" + "a" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["PARTNER_SCOPE_DIGEST_INTACT"],
            "excluded_claims": ["FABRICATION_NOT_AUTHORIZED"],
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


def _valid_partner_integration_record(
    *, provenance: dict[str, Any] | None = None
) -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_rd.partner_integration.v0.1",
        "contract_id": "ARKHE-HARDWARE-PARTNER-INTEGRATION-CONTRACT-v0.1",
        "integration_record_id": "hwrd-pi-2026-0001",
        "epistemic_status": "SPECIFIED_DRAFT",
        "phase0_locks": {
            "PARTNER_INTEGRATION_CONTRACT": "SPECIFIED_DRAFT",
            "PARTNER_INTEGRATION": "NOT_AUTHORIZED",
            "PARTNERSHIPS": "NOT_ESTABLISHED",
            "FABRICATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
            "authority_eligible": False,
        },
        "partner_profile": {
            "partner_entity_id": "external-foundry-partner-01",
            "partner_role": "FOUNDRY",
            "contract_scope_digest": "sha256:" + "3" * 64,
            "nda_and_escrow_verified": True,
            "export_control_cleared": True,
            "agreement_valid_from_utc": "2026-01-01T00:00:00Z",
            "agreement_valid_until_utc": "2027-01-01T00:00:00Z",
        },
        "independence_boundary": {
            "arkhe_sponsor_entity_id": "arkhe-hardware-lab-sponsor-01",
            "independent_verifier_entity_id": "external-accredited-verifier-09",
            "partner_participation_counts_as_independent_validation": False,
            "partner_can_self_certify": False,
            "aaca_role": "READ_ONLY_OBSERVER",
            "aaca_can_approve_partner": False,
        },
        "ip_and_transfer_controls": {
            "pre_transfer_ip_registered": True,
            "ip_registration_digest": "sha256:" + "4" * 64,
            "hbom_manifest_digest": "blake3:" + "5" * 64,
            "sample_custody_seal_digest": "sha256:" + "6" * 64,
            "raw_secrets_excluded": True,
        },
        "provenance": provenance if provenance is not None else _valid_provenance_v01(),
        "recorded_at_utc": "2026-12-30T10:30:00Z",
        "immutable_contract_refs": {
            "architecture_contract_id": (
                "https://arkhe.computer/schemas/hardware-rd/v0.1/"
                "ARKHE-HARDWARE-RD-ARCHITECTURE-v0.1.schema.json"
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


def test_pi_t001_schema_structure_and_positive_records() -> None:
    """PI-T001: valida meta-schema, fechamento de objetos e registros positivos v0.1 e v0.4."""
    schema, registry = _load_schema_and_registry()
    _require(schema.get("$schema") == EXPECTED_DRAFT, "$schema deve ser Draft 2020-12")
    _require(schema.get("$id") == EXPECTED_SCHEMA_ID, "$id divergente")
    _require(
        tuple(schema["x-arkhe-contract"]["test_cases"]) == EXPECTED_TEST_CASES,
        "x-arkhe-contract.test_cases deve cobrir PI-T001..PI-T010",
    )
    if jsonschema is not None:
        jsonschema.Draft202012Validator.check_schema(schema)

    closure_errors: list[str] = []
    _check_closed_objects(schema, "$", closure_errors)
    _require(not closure_errors, f"Objetos abertos encontrados: {closure_errors}")

    for prov in (_valid_provenance_v01(), _valid_provenance_v04()):
        rec = _valid_partner_integration_record(provenance=prov)
        _require(_evaluate_both(rec, schema, registry) == [], "Registro positivo deveria passar")
        _require(
            validate_cross_field_invariants(rec) == [],
            "Invariantes relacionais do registro positivo deveriam passar",
        )


def test_pi_t002_phase0_locks_reject_premature_promotion() -> None:
    """PI-T002: rejeita fail-closed promoção prematura de qualquer trava de Fase 0."""
    schema, registry = _load_schema_and_registry()
    mutations: tuple[tuple[str, Any], ...] = (
        ("PARTNER_INTEGRATION_CONTRACT", "AUTHORIZED"),
        ("PARTNER_INTEGRATION_CONTRACT", "FROZEN"),
        ("PARTNER_INTEGRATION", "AUTHORIZED"),
        ("PARTNERSHIPS", "ESTABLISHED"),
        ("FABRICATION", "AUTHORIZED"),
        ("FREEZE", "AUTHORIZED"),
        ("authority_eligible", True),
    )
    for key, value in mutations:
        rec = _valid_partner_integration_record()
        rec["phase0_locks"][key] = value
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: promoção prematura {key}={value!r} deveria falhar",
        )


def test_pi_t003_partner_cannot_be_independent_validator_or_self_certify() -> None:
    """PI-T003: bloqueia contagem de parceiro como validação independente e autocertificação."""
    schema, registry = _load_schema_and_registry()
    for field in (
        "partner_participation_counts_as_independent_validation",
        "partner_can_self_certify",
    ):
        rec = _valid_partner_integration_record()
        rec["independence_boundary"][field] = True
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: {field}=True deveria ser rejeitado",
        )


def test_pi_t004_cross_field_entity_collision_rejected() -> None:
    """PI-T004: colisão entre partner_entity_id/sponsor e independent_verifier_entity_id falha."""
    rec_partner_eq = _valid_partner_integration_record()
    rec_partner_eq["independence_boundary"]["independent_verifier_entity_id"] = rec_partner_eq[
        "partner_profile"
    ]["partner_entity_id"]
    _require(
        bool(validate_cross_field_invariants(rec_partner_eq)),
        "FAIL_CLOSED: parceiro igual ao verificador independente deveria falhar",
    )

    rec_sponsor_eq = _valid_partner_integration_record()
    rec_sponsor_eq["independence_boundary"]["independent_verifier_entity_id"] = rec_sponsor_eq[
        "independence_boundary"
    ]["arkhe_sponsor_entity_id"]
    _require(
        bool(validate_cross_field_invariants(rec_sponsor_eq)),
        "FAIL_CLOSED: patrocinador igual ao verificador independente deveria falhar",
    )


def test_pi_t005_aaca_and_agi_go_authority_escalation_rejected() -> None:
    """PI-T005: bloqueia aprovação por AACA e identidades AACA/AGI.go em papéis de parceiro/verificador."""
    schema, registry = _load_schema_and_registry()
    cases: list[dict[str, Any]] = []

    r1 = _valid_partner_integration_record()
    r1["independence_boundary"]["aaca_can_approve_partner"] = True
    cases.append(r1)

    r2 = _valid_partner_integration_record()
    r2["independence_boundary"]["aaca_role"] = "APPROVER"
    cases.append(r2)

    r3 = _valid_partner_integration_record()
    r3["partner_profile"]["partner_entity_id"] = "AACA"
    cases.append(r3)

    r4 = _valid_partner_integration_record()
    r4["independence_boundary"]["independent_verifier_entity_id"] = "AGI.go"
    cases.append(r4)

    for idx, rec in enumerate(cases, start=1):
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: escalada de autoridade caso #{idx} deveria falhar",
        )


def test_pi_t006_ip_nda_export_and_secrets_bypass_rejected() -> None:
    """PI-T006: bloqueia bypass de registro prévio de PI, NDA/escrow, exportação e segredos brutos."""
    schema, registry = _load_schema_and_registry()
    mutations = (
        ("partner_profile", "nda_and_escrow_verified", False),
        ("partner_profile", "export_control_cleared", False),
        ("ip_and_transfer_controls", "pre_transfer_ip_registered", False),
        ("ip_and_transfer_controls", "raw_secrets_excluded", False),
    )
    for section, field, value in mutations:
        rec = _valid_partner_integration_record()
        rec[section][field] = value
        _require(
            bool(_evaluate_both(rec, schema, registry)),
            f"FAIL_CLOSED: {section}.{field}={value!r} deveria ser rejeitado",
        )


def test_pi_t007_invalid_rfc3339_date_and_inverted_validity_window_rejected() -> None:
    """PI-T007: rejeita data calendárica inválida (2026-02-30) e janela de acordo invertida."""
    schema, registry = _load_schema_and_registry()
    rec_bad_date = _valid_partner_integration_record()
    rec_bad_date["partner_profile"]["agreement_valid_from_utc"] = "2026-02-30T10:00:00Z"
    _require(
        bool(_evaluate_both(rec_bad_date, schema, registry)),
        "FAIL_CLOSED: data calendárica inválida deveria ser rejeitada",
    )

    rec_inverted = _valid_partner_integration_record()
    rec_inverted["partner_profile"]["agreement_valid_from_utc"] = "2026-12-30T12:00:00Z"
    rec_inverted["partner_profile"]["agreement_valid_until_utc"] = "2026-12-29T12:00:00Z"
    _require(
        bool(validate_cross_field_invariants(rec_inverted)),
        "FAIL_CLOSED: janela contratual invertida deveria falhar",
    )


def test_pi_t008_undeclared_additional_properties_rejected() -> None:
    """PI-T008: rejeita propriedades adicionais não declaradas na raiz e em objetos aninhados."""
    schema, registry = _load_schema_and_registry()
    rec_root = _valid_partner_integration_record()
    rec_root["silent_waiver"] = True
    _require(
        bool(_evaluate_both(rec_root, schema, registry)),
        "FAIL_CLOSED: propriedade adicional na raiz deveria falhar",
    )

    rec_nested = _valid_partner_integration_record()
    rec_nested["partner_profile"]["undocumented_flag"] = True
    _require(
        bool(_evaluate_both(rec_nested, schema, registry)),
        "FAIL_CLOSED: propriedade adicional em partner_profile deveria falhar",
    )


def test_pi_t009_provenance_readonly_composition_and_tampered_ref() -> None:
    """PI-T009: valida composição somente leitura com AOS-PROVENANCE-001 e rejeita adulterações."""
    schema, registry = _load_schema_and_registry()

    rec_self_ver = _valid_partner_integration_record(provenance=_valid_provenance_v01())
    rec_self_ver["provenance"]["self_verification_allowed"] = True
    _require(
        bool(_evaluate_both(rec_self_ver, schema, registry)),
        "FAIL_CLOSED: self_verification_allowed=True em AOS-PROVENANCE-001 deveria falhar",
    )

    rec_trust = _valid_partner_integration_record(provenance=_valid_provenance_v04())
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
        _valid_partner_integration_record(), tampered, root_schema=tampered, registry=registry
    )
    _require(
        any("$ref externo não registrado" in err for err in errors),
        "FAIL_CLOSED: $ref adulterado de AOS-PROVENANCE-001 deveria falhar",
    )


def test_pi_t010_missing_schema_fails_closed_and_workflow_discovers_suite(tmp_path: Path) -> None:
    """PI-T010: ausência do schema falha fechado e contracts-guard.yml descobre esta suíte."""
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
