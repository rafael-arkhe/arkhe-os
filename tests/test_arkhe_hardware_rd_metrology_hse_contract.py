"""Suíte consumidora fail-closed para ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.

Valida o contrato JSON Schema Draft 2020-12
`docs/contracts/ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json` em modo
fail-closed (executada por `.github/workflows/contracts-guard.yml`), garantindo:
- composição estritamente somente leitura com `docs/contracts/AOS-PROVENANCE-001.schema.json`
  (v0.4.0), cobrindo encadeamento `AOS-EFFECT-HASH-1` (v0.1) e separação ortogonal
  `integrity` vs `trust` (v0.4);
- rejeição fail-closed de autoverificação (`executor_entity_id == independent_verifier_entity_id`);
- rejeição fail-closed quando parceiro fabricante assina a própria validação independente
  (`manufacturing_partner_entity_id == independent_verifier_entity_id` ou
  `partner_participation_counts_as_independent_validation: true`);
- rejeição fail-closed quando `AACA` é listado como aprovador HSE ou certificador metrológico
  (`aaca_role != "OBSERVATION_ONLY"` ou identificadores `AACA`);
- distinção normativa frente a e-stop em software (`HardwareStopSink`);
- travas de Fase 0 (`PHYSICAL_TESTS == "NOT_AUTHORIZED"` e
  `INDUSTRIAL_VALIDATION == "NOT_ESTABLISHED"`) e cadeia de calibração, custódia e PI;
- integridade somente leitura de `docs/contracts/AOS-PROVENANCE-001.schema.json`.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]
SCHEMA_REL_PATH = Path("docs/contracts/ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json")
PROVENANCE_SCHEMA_REL_PATH = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")
CALIBRATION_PROFILES_SCHEMA_REL_PATH = Path(
    "docs/contracts/ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json"
)

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/hardware-rd/v0.1/"
    "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1.schema.json"
)
EXPECTED_PROVENANCE_REF = "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _json_equal(left: Any, right: Any) -> bool:
    """Compara valores JSON preservando distinção estrita entre bool e int/float."""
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
    """Valida o tipo primitivo JSON Schema excluindo bool de integer/number."""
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
    """Resolve ponteiro JSON local (`#/$defs/...`) em modo fail-closed."""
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
    """Faz parse de timestamp RFC 3339 UTC estrito (ex.: rejeita 2026-02-30)."""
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
                    instance,
                    target,
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )
        elif ref in registry:
            target_root = registry[ref]
            errors.extend(
                evaluate_schema(
                    instance,
                    target_root,
                    root_schema=target_root,
                    registry=registry,
                    path=path,
                )
            )
        else:
            return [f"{path}: $ref externo não registrado em modo offline: {ref!r}"]

    if "type" in subschema:
        expected = subschema["type"]
        allowed_types = [expected] if isinstance(expected, str) else list(expected)
        if not any(_matches_json_type(instance, t) for t in allowed_types):
            errors.append(
                f"{path}: tipo inválido (esperado {expected!r}, obtido {type(instance).__name__})"
            )
            return errors

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(
            f"{path}: valor divergente de const {subschema['const']!r} (obtido {instance!r})"
        )

    if "enum" in subschema:
        if not any(_json_equal(instance, candidate) for candidate in subschema["enum"]):
            errors.append(
                f"{path}: valor {instance!r} fora do enum permitido {subschema['enum']!r}"
            )

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength={subschema['minLength']}")
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength={subschema['maxLength']}")
        if (
            "pattern" in subschema
            and re.search(_ecma_pattern_to_python(subschema["pattern"]), instance) is None
        ):
            errors.append(
                f"{path}: string {instance!r} não satisfaz pattern {subschema['pattern']!r}"
            )
        if subschema.get("format") == "date-time" and _parse_strict_rfc3339_utc(instance) is None:
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor {instance!r} menor que minimum={subschema['minimum']}")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor {instance!r} maior que maximum={subschema['maximum']}")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMinimum={subschema['exclusiveMinimum']}"
            )
        if "exclusiveMaximum" in subschema and instance >= subschema["exclusiveMaximum"]:
            errors.append(
                f"{path}: valor {instance!r} não satisfaz "
                f"exclusiveMaximum={subschema['exclusiveMaximum']}"
            )

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: lista com menos itens que minItems={subschema['minItems']}")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: lista com mais itens que maxItems={subschema['maxItems']}")
        if subschema.get("uniqueItems") is True:
            seen: list[Any] = []
            for item in instance:
                if any(_json_equal(item, prev) for prev in seen):
                    errors.append(f"{path}: lista viola uniqueItems com item duplicado {item!r}")
                    break
                seen.append(item)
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
        for req_key in subschema.get("required", []):
            if req_key not in instance:
                errors.append(f"{path}: propriedade obrigatória ausente: {req_key!r}")

        declared_props = subschema.get("properties", {})
        if subschema.get("additionalProperties") is False:
            for key in instance:
                if key not in declared_props:
                    errors.append(f"{path}: propriedade adicional proibida: {key!r}")

        for key, prop_schema in declared_props.items():
            if key in instance and isinstance(prop_schema, dict):
                errors.extend(
                    evaluate_schema(
                        instance[key],
                        prop_schema,
                        root_schema=root_schema,
                        registry=registry,
                        path=f"{path}.{key}",
                    )
                )

    if "allOf" in subschema:
        for branch in subschema["allOf"]:
            errors.extend(
                evaluate_schema(
                    instance,
                    branch,
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    if "not" in subschema and isinstance(subschema["not"], dict):
        negated_errors = evaluate_schema(
            instance,
            subschema["not"],
            root_schema=root_schema,
            registry=registry,
            path=path,
        )
        if not negated_errors:
            errors.append(f"{path}: valor {instance!r} viola restrição 'not'")

    if "if" in subschema:
        cond_errors = evaluate_schema(
            instance,
            subschema["if"],
            root_schema=root_schema,
            registry=registry,
            path=path,
        )
        if not cond_errors:
            if "then" in subschema:
                errors.extend(
                    evaluate_schema(
                        instance,
                        subschema["then"],
                        root_schema=root_schema,
                        registry=registry,
                        path=path,
                    )
                )
        elif "else" in subschema:
            errors.extend(
                evaluate_schema(
                    instance,
                    subschema["else"],
                    root_schema=root_schema,
                    registry=registry,
                    path=path,
                )
            )

    if "oneOf" in subschema:
        matching_branches = 0
        for branch in subschema["oneOf"]:
            branch_errors = evaluate_schema(
                instance,
                branch,
                root_schema=root_schema,
                registry=registry,
                path=path,
            )
            if not branch_errors:
                matching_branches += 1
        if matching_branches != 1:
            errors.append(
                f"{path}: oneOf exige exatamente 1 ramo válido (encontrados {matching_branches})"
            )

    return errors


def evaluate_cross_field_invariants(instance: dict[str, Any]) -> list[str]:
    """Valida invariantes cruzados fail-closed não expressáveis apenas por keywords estáticas."""
    errors: list[str] = []

    verification = instance.get("independent_verification", {})
    if isinstance(verification, dict):
        executor = verification.get("executor_entity_id")
        verifier = verification.get("independent_verifier_entity_id")
        partner = verification.get("manufacturing_partner_entity_id")

        if isinstance(executor, str) and isinstance(verifier, str) and executor == verifier:
            errors.append(
                "FAIL_CLOSED (HWRD-I02): autoverificação proibida — "
                "executor_entity_id == independent_verifier_entity_id"
            )
        if isinstance(partner, str) and isinstance(verifier, str) and partner == verifier:
            errors.append(
                "FAIL_CLOSED (HWRD-I03): parceiro fabricante não pode assinar a própria "
                "validação independente (manufacturing_partner_entity_id == "
                "independent_verifier_entity_id)"
            )

    provenance = instance.get("provenance_composition", {})
    if isinstance(provenance, dict):
        chain_rec = provenance.get("effect_hash_chain_record", {})
        if isinstance(chain_rec, dict):
            p_exec = chain_rec.get("executor_identity_ref")
            p_ver = chain_rec.get("independent_verifier_identity_ref")
            if isinstance(p_exec, str) and isinstance(p_ver, str) and p_exec == p_ver:
                errors.append(
                    "FAIL_CLOSED (UCF-I04/HWRD-I02): autoverificação proibida em "
                    "AOS-PROVENANCE-001 (executor_identity_ref == "
                    "independent_verifier_identity_ref)"
                )

    calibration = instance.get("metrology_calibration_chain", {})
    if isinstance(calibration, dict):
        cal_at = calibration.get("calibrated_at_utc")
        valid_until = calibration.get("calibration_valid_until_utc")
        if isinstance(cal_at, str) and isinstance(valid_until, str):
            dt_cal = _parse_strict_rfc3339_utc(cal_at)
            dt_valid = _parse_strict_rfc3339_utc(valid_until)
            if dt_cal is not None and dt_valid is not None and dt_valid <= dt_cal:
                errors.append(
                    "FAIL_CLOSED (HWRD-I08): calibration_valid_until_utc deve ser estritamente "
                    "posterior a calibrated_at_utc"
                )

    return errors


def validate_record_fail_closed(
    instance: dict[str, Any],
    schema: dict[str, Any],
    registry: dict[str, dict[str, Any]],
) -> list[str]:
    """Executa validação JSON Schema Draft 2020-12 + invariantes cruzados (e jsonschema se instalado)."""
    errors = evaluate_schema(instance, schema, root_schema=schema, registry=registry)
    errors.extend(evaluate_cross_field_invariants(instance))

    try:
        from jsonschema import Draft202012Validator, FormatChecker
        from referencing import Registry, Resource
    except ImportError:
        return errors

    js_registry = Registry().with_resources(
        [(uri, Resource.from_contents(doc)) for uri, doc in registry.items()]
    )
    validator = Draft202012Validator(
        schema,
        registry=js_registry,
        format_checker=FormatChecker(),
    )
    for err in validator.iter_errors(instance):
        errors.append(f"jsonschema: {err.message}")

    return errors


def _check_closed_objects(node: Any, path: str, errors: list[str]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            errors.append(f"{path}: objeto estrutural sem additionalProperties: false")
        for key, value in node.items():
            if key in ("if", "then", "else", "not", "x-arkhe-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", errors)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", errors)


def _load_schema_and_registry(
    repo_root: Path,
) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
    """Carrega o schema principal e AOS-PROVENANCE-001 em modo fail-closed."""
    schema_path = repo_root / SCHEMA_REL_PATH
    if not schema_path.is_file():
        raise ValueError(f"FAIL_CLOSED: schema ausente: {SCHEMA_REL_PATH.as_posix()}")

    provenance_path = repo_root / PROVENANCE_SCHEMA_REL_PATH
    if not provenance_path.is_file():
        raise ValueError(
            f"FAIL_CLOSED: schema referenciado ausente: {PROVENANCE_SCHEMA_REL_PATH.as_posix()}"
        )

    schema = json.loads(schema_path.read_text(encoding="utf-8"))
    provenance_schema = json.loads(provenance_path.read_text(encoding="utf-8"))
    registry = {EXPECTED_PROVENANCE_REF: provenance_schema}
    return schema, registry


def _valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1 (AOS-EFFECT-HASH-1)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-chain-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "org:arkhe-rd-executor-01",
        "independent_verifier_identity_ref": "org:iso17025-independent-lab-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R3",
        "recorded_at_utc": "2026-12-30T10:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integrity vs trust ortogonais)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-hwrd-trust-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "CALIBRATION_RECORD_SIGNED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": [
                "PHYSICAL_TESTS_AUTHORIZED_NOT_IMPLIED",
                "INDUSTRIAL_VALIDATION_NOT_IMPLIED",
            ],
            "trust_anchor_ref": "arkhe-metrology-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2026-12-30T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def _valid_hardware_rd_record(
    *,
    hse_authority_type: str = "ACCREDITED_INSTITUTIONAL_HSE_OFFICER",
    hse_authority_entity_id: str | None = "hse:inst-lab-officer-07",
) -> dict[str, Any]:
    """Constrói registro completo válido em Fase 0 para o contrato HSE/metrologia/PI."""
    return {
        "schema_version": "arkhe.hardware_rd.metrology_hse_evidence.v0.1",
        "contract_id": "ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1",
        "evidence_record_id": "hwrd-metrology-hse-0001",
        "PHYSICAL_TESTS": "NOT_AUTHORIZED",
        "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
        "authority_eligible": False,
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": (
            "Dossiê documental Fase 0 de rastreabilidade metrológica, custódia e PI; "
            "ensaios físicos não autorizados e validação industrial não estabelecida."
        ),
        "independent_verification": {
            "executor_entity_id": "org:arkhe-rd-executor-01",
            "independent_verifier_entity_id": "org:iso17025-independent-lab-02",
            "manufacturing_partner_entity_id": "org:foundry-partner-03",
            "self_verification_allowed": False,
            "partner_participation_counts_as_independent_validation": False,
            "verifier_is_manufacturing_partner": False,
            "disjoint_entities_rule": (
                "executor_entity_id != independent_verifier_entity_id && "
                "manufacturing_partner_entity_id != independent_verifier_entity_id"
            ),
        },
        "hse_and_metrology_authority": {
            "hse_authority_type": hse_authority_type,
            "hse_authority_entity_id": hse_authority_entity_id,
            "aaca_role": "OBSERVATION_ONLY",
            "aaca_may_approve_hse": False,
            "aaca_may_certify_metrology": False,
            "software_estop_boundary": {
                "software_estop_component": "HardwareStopSink",
                "software_estop_contract_ref": (
                    "rafael-arkhe/arkhe-chain/kernel/arkhe-gate/tests/"
                    "hardware_stop_sink_contract.rs"
                ),
                "software_estop_scope": "SOFTWARE_INTERLOCK_ONLY",
                "software_estop_replaces_physical_hse_authority": False,
            },
        },
        "metrology_calibration_chain": {
            "reference_standard_id": "NIST-SI-OPTICAL-POWER-STD-2026",
            "traceability_chain_ref": "BIPM-CIPM-MRA/INMETRO-ISO17025-CAL-2026",
            "expanded_uncertainty": {
                "value": 0.015,
                "unit": "dB",
                "coverage_factor_k": 2.0,
                "confidence_level_percent": 95.45,
            },
            "calibration_certificate_id": "CERT-ISO17025-2026-0412",
            "calibrated_at_utc": "2026-06-01T08:00:00Z",
            "calibration_valid_until_utc": "2027-06-01T08:00:00Z",
            "metrology_certifier_authority_type": "ISO_IEC_17025_ACCREDITED_LAB",
            "metrology_certifier_entity_id": "lab:inmetro-accredited-metrology-09",
        },
        "sample_custody": {
            "sample_id": "SAMPLE-WAFER-LOT01-DIE04",
            "custody_chain_digest": "sha256:" + "c" * 64,
            "custodian_entity_id": "org:accredited-sample-vault-04",
            "tamper_evident_seal_id": "SEAL-TE-2026-9941",
            "custody_log_continuous": True,
        },
        "ip_and_provenance_registration": {
            "ip_disclosure_record_id": "IP-DISC-ARKHE-2026-0001",
            "ip_manifest_digest": "sha256:" + "d" * 64,
            "origin_entity_id": "org:arkhe-rd-origin-01",
            "ip_registered_at_utc": "2026-12-29T18:00:00Z",
            "registered_before_external_transfer": True,
            "external_transfer_authorized": False,
        },
        "provenance_composition": {
            "effect_hash_chain_record": _valid_provenance_v01(),
            "integrity_trust_assessment": _valid_provenance_v04(),
        },
        "recorded_at_utc": "2026-12-30T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_REF,
            "auth_contract_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
            "effect_contract_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
            "recovery_contract_id": (
                "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"
            ),
        },
    }


def validate_hardware_rd_metrology_hse_contract(repo_root: Path) -> None:
    """Valida a estrutura fechada do schema, referências a AOS-PROVENANCE-001 e vetores positivos."""
    schema, registry = _load_schema_and_registry(repo_root)
    errors: list[str] = []

    if schema.get("$schema") != EXPECTED_DRAFT:
        errors.append(f"$schema inválido: {schema.get('$schema')!r}")
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        errors.append(f"$id inválido: {schema.get('$id')!r}")

    _check_closed_objects(schema, "$", errors)

    props = schema.get("properties", {})
    if props.get("PHYSICAL_TESTS", {}).get("const") != "NOT_AUTHORIZED":
        errors.append("properties.PHYSICAL_TESTS deve travar const: 'NOT_AUTHORIZED'")
    if props.get("INDUSTRIAL_VALIDATION", {}).get("const") != "NOT_ESTABLISHED":
        errors.append("properties.INDUSTRIAL_VALIDATION deve travar const: 'NOT_ESTABLISHED'")
    if props.get("authority_eligible", {}).get("const") is not False:
        errors.append("properties.authority_eligible deve declarar const: false")

    defs = schema.get("$defs", {})
    hse_props = defs.get("HseAndMetrologyAuthority", {}).get("properties", {})
    if hse_props.get("aaca_role", {}).get("const") != "OBSERVATION_ONLY":
        errors.append("HseAndMetrologyAuthority.aaca_role deve travar const: 'OBSERVATION_ONLY'")

    ind_props = defs.get("IndependentVerification", {}).get("properties", {})
    if (
        ind_props.get("partner_participation_counts_as_independent_validation", {}).get("const")
        is not False
    ):
        errors.append(
            "IndependentVerification.partner_participation_counts_as_independent_validation "
            "deve travar const: false"
        )

    prov_props = defs.get("ProvenanceComposition", {}).get("properties", {})
    for field_name in ("effect_hash_chain_record", "integrity_trust_assessment"):
        all_of = prov_props.get(field_name, {}).get("allOf", [])
        refs = [branch.get("$ref") for branch in all_of if isinstance(branch, dict)]
        if EXPECTED_PROVENANCE_REF not in refs:
            errors.append(
                f"ProvenanceComposition.{field_name} deve compor via $ref com "
                f"{EXPECTED_PROVENANCE_REF}"
            )

    for positive_record in (
        _valid_hardware_rd_record(),
        _valid_hardware_rd_record(
            hse_authority_type="NOT_APPLICABLE_PHASE_0_NON_PHYSICAL",
            hse_authority_entity_id=None,
        ),
    ):
        record_errors = validate_record_fail_closed(positive_record, schema, registry)
        if record_errors:
            errors.append(f"vetor positivo rejeitado: {record_errors[0]}")

    if errors:
        joined = "\n - ".join(errors)
        raise ValueError(
            f"FAIL_CLOSED: violação de ARKHE-HARDWARE-RD-METROLOGY-HSE-EVIDENCE-v0.1:\n - {joined}"
        )


def test_hardware_rd_metrology_hse_contract_structure_and_positive_record() -> None:
    """Valida a estrutura fechada do schema e os vetores positivos de Fase 0."""
    validate_hardware_rd_metrology_hse_contract(REPO_ROOT)


def test_rejects_partner_self_validation_and_aaca_hse_authority() -> None:
    """Teste consumidor obrigatório: rejeita autoverificação, parceiro validador, AACA HSE/metrologia e promoção Fase 0."""
    schema, registry = _load_schema_and_registry(REPO_ROOT)

    negative_vectors: list[tuple[str, Callable[[dict[str, Any]], None]]] = [
        # 1. Autoverificação (executor_entity_id == independent_verifier_entity_id)
        (
            "self_verification_same_executor_and_verifier",
            lambda doc: doc["independent_verification"].__setitem__(
                "independent_verifier_entity_id",
                doc["independent_verification"]["executor_entity_id"],
            ),
        ),
        (
            "self_verification_allowed_true",
            lambda doc: doc["independent_verification"].__setitem__(
                "self_verification_allowed", True
            ),
        ),
        (
            "provenance_v01_same_executor_and_verifier",
            lambda doc: doc["provenance_composition"]["effect_hash_chain_record"].__setitem__(
                "independent_verifier_identity_ref",
                doc["provenance_composition"]["effect_hash_chain_record"]["executor_identity_ref"],
            ),
        ),
        (
            "provenance_v01_self_verification_allowed_true",
            lambda doc: doc["provenance_composition"]["effect_hash_chain_record"].__setitem__(
                "self_verification_allowed", True
            ),
        ),
        # 2. Parceiro fabricante assinando a própria validação independente
        (
            "manufacturing_partner_signs_independent_validation",
            lambda doc: doc["independent_verification"].__setitem__(
                "independent_verifier_entity_id",
                doc["independent_verification"]["manufacturing_partner_entity_id"],
            ),
        ),
        (
            "partner_participation_counts_as_independent_validation_true",
            lambda doc: doc["independent_verification"].__setitem__(
                "partner_participation_counts_as_independent_validation", True
            ),
        ),
        (
            "verifier_is_manufacturing_partner_true",
            lambda doc: doc["independent_verification"].__setitem__(
                "verifier_is_manufacturing_partner", True
            ),
        ),
        # 3. AACA listado como aprovador HSE ou certificador metrológico
        (
            "aaca_role_promoted_to_hse_approver",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__("aaca_role", "HSE_APPROVER"),
        ),
        (
            "aaca_role_promoted_to_metrology_certifier",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "aaca_role", "METROLOGY_CERTIFIER"
            ),
        ),
        (
            "aaca_may_approve_hse_true",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "aaca_may_approve_hse", True
            ),
        ),
        (
            "aaca_may_certify_metrology_true",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "aaca_may_certify_metrology", True
            ),
        ),
        (
            "hse_authority_type_set_to_aaca",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "hse_authority_type", "AACA"
            ),
        ),
        (
            "hse_authority_entity_id_references_aaca",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "hse_authority_entity_id", "org:AACA-hse-approver-01"
            ),
        ),
        (
            "metrology_certifier_authority_type_set_to_aaca",
            lambda doc: doc["metrology_calibration_chain"].__setitem__(
                "metrology_certifier_authority_type", "AACA"
            ),
        ),
        (
            "metrology_certifier_entity_id_references_aaca",
            lambda doc: doc["metrology_calibration_chain"].__setitem__(
                "metrology_certifier_entity_id", "aaca:metrology-certifier-01"
            ),
        ),
        (
            "independent_verifier_entity_id_references_aaca",
            lambda doc: doc["independent_verification"].__setitem__(
                "independent_verifier_entity_id", "AACA-verifier-01"
            ),
        ),
        # 4. Distinção frente a e-stop em software (HardwareStopSink)
        (
            "hardware_stop_sink_replaces_physical_hse",
            lambda doc: doc["hse_and_metrology_authority"]["software_estop_boundary"].__setitem__(
                "software_estop_replaces_physical_hse_authority", True
            ),
        ),
        (
            "hardware_stop_sink_scope_promoted",
            lambda doc: doc["hse_and_metrology_authority"]["software_estop_boundary"].__setitem__(
                "software_estop_scope", "PHYSICAL_HSE_APPROVED"
            ),
        ),
        # 5. Promoção de travas Fase 0
        (
            "phase_0_physical_tests_authorized",
            lambda doc: doc.__setitem__("PHYSICAL_TESTS", "AUTHORIZED"),
        ),
        (
            "phase_0_industrial_validation_established",
            lambda doc: doc.__setitem__("INDUSTRIAL_VALIDATION", "ESTABLISHED"),
        ),
        (
            "authority_eligible_promoted_to_true",
            lambda doc: doc.__setitem__("authority_eligible", True),
        ),
        # 6. Quebra de ortogonalidade integrity vs trust e cadeia AOS-EFFECT-HASH-1
        (
            "provenance_v04_integrity_implies_trust_true",
            lambda doc: doc["provenance_composition"]["integrity_trust_assessment"][
                "scope_of_assertion"
            ].__setitem__("integrity_implies_trust", True),
        ),
        (
            "provenance_v01_hash_chain_profile_tampered",
            lambda doc: doc["provenance_composition"]["effect_hash_chain_record"].__setitem__(
                "hash_chain_profile", "CUSTOM-HASH-1"
            ),
        ),
        # 7. Calibração, custódia, PI e fechamento estrito
        (
            "calibration_expired_or_inverted_window",
            lambda doc: doc["metrology_calibration_chain"].__setitem__(
                "calibration_valid_until_utc", "2026-06-01T08:00:00Z"
            ),
        ),
        (
            "expanded_uncertainty_non_positive",
            lambda doc: doc["metrology_calibration_chain"]["expanded_uncertainty"].__setitem__(
                "value", 0
            ),
        ),
        (
            "sample_custody_discontinuous",
            lambda doc: doc["sample_custody"].__setitem__("custody_log_continuous", False),
        ),
        (
            "ip_not_registered_before_external_transfer",
            lambda doc: doc["ip_and_provenance_registration"].__setitem__(
                "registered_before_external_transfer", False
            ),
        ),
        (
            "external_transfer_authorized_in_phase_0",
            lambda doc: doc["ip_and_provenance_registration"].__setitem__(
                "external_transfer_authorized", True
            ),
        ),
        (
            "accredited_hse_type_with_null_entity_id",
            lambda doc: doc["hse_and_metrology_authority"].__setitem__(
                "hse_authority_entity_id", None
            ),
        ),
        (
            "unknown_additional_property_rejected",
            lambda doc: doc.__setitem__("undeclared_hse_waiver", True),
        ),
        (
            "invalid_rfc3339_utc_timestamp_rejected",
            lambda doc: doc.__setitem__("recorded_at_utc", "2026-02-30T10:00:00Z"),
        ),
    ]

    for label, mutator in negative_vectors:
        candidate = copy.deepcopy(_valid_hardware_rd_record())
        mutator(candidate)
        validation_errors = validate_record_fail_closed(candidate, schema, registry)
        _require(
            validation_errors,
            f"FAIL_CLOSED: vetor negativo deveria ser rejeitado pelo contrato ({label})",
        )


def test_aos_provenance_001_readonly_integrity() -> None:
    """Garante integridade somente leitura de AOS-PROVENANCE-001.schema.json (v0.4.0)."""
    provenance_path = REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH
    _require(provenance_path.is_file(), "AOS-PROVENANCE-001.schema.json ausente")
    provenance = json.loads(provenance_path.read_text(encoding="utf-8"))

    _require(
        provenance.get("$id") == EXPECTED_PROVENANCE_REF,
        'Falha de asserção de contrato: provenance.get("$id") == EXPECTED_PROVENANCE_REF',
    )
    meta = provenance.get("x-aos-contract", {})
    _require(
        meta.get("contract_id") == "AOS-PROVENANCE-001",
        'Falha de asserção de contrato: meta.get("contract_id") == "AOS-PROVENANCE-001"',
    )
    _require(
        meta.get("version") == "0.4.0",
        'Falha de asserção de contrato: meta.get("version") == "0.4.0"',
    )

    props = provenance.get("properties", {})
    _require(
        props.get("hash_chain_profile", {}).get("const") == "AOS-EFFECT-HASH-1",
        'Falha de asserção de contrato: props.get("hash_chain_profile", {}).get("const") == "AOS-EFFECT-HASH-1"',
    )
    _require(
        props.get("self_verification_allowed", {}).get("const") is False,
        'Falha de asserção de contrato: props.get("self_verification_allowed", {}).get("const") is False',
    )
    _require(
        props.get("integrity", {}).get("enum") == ["INTACT", "ALTERED", "NOT_CHECKABLE"],
        'Falha de asserção de contrato: props.get("integrity", {}).get("enum") == ["INTACT", "ALTERED", "NOT_CHECKABLE"]',
    )
    _require(
        props.get("trust", {}).get("enum")
        == [
            "TRUSTED_ANCHOR",
            "UNTRUSTED_ANCHOR",
            "NO_ANCHOR",
            "NOT_APPLICABLE",
        ],
        'Falha de asserção de contrato: props.get("trust", {}).get("enum") == [ "TRUSTED_ANCHOR", "UNTRUSTED_ANCHOR", "NO_ANCHOR", "NOT_A...',
    )
    scope_props = provenance.get("$defs", {}).get("ScopeOfAssertion", {}).get("properties", {})
    _require(
        scope_props.get("integrity_implies_trust", {}).get("const") is False,
        'Falha de asserção de contrato: scope_props.get("integrity_implies_trust", {}).get("const") is False',
    )


def test_fails_closed_when_schema_missing(tmp_path: Path) -> None:
    """Ausência do arquivo de schema deve falhar imediatamente em modo fail-closed."""
    with pytest.raises(ValueError, match="FAIL_CLOSED: schema ausente"):
        validate_hardware_rd_metrology_hse_contract(tmp_path)


def test_fails_closed_when_provenance_ref_tampered(tmp_path: Path) -> None:
    """Remoção ou adulteração do $ref para AOS-PROVENANCE-001.schema.json deve falhar fechado."""
    target = tmp_path / SCHEMA_REL_PATH
    target.parent.mkdir(parents=True, exist_ok=True)
    schema = json.loads((REPO_ROOT / SCHEMA_REL_PATH).read_text(encoding="utf-8"))
    schema["$defs"]["ProvenanceComposition"]["properties"]["effect_hash_chain_record"] = {
        "type": "object",
        "additionalProperties": False,
    }
    target.write_text(json.dumps(schema, indent=2), encoding="utf-8")

    prov_dst = tmp_path / PROVENANCE_SCHEMA_REL_PATH
    prov_dst.write_text(
        (REPO_ROOT / PROVENANCE_SCHEMA_REL_PATH).read_text(encoding="utf-8"),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match=r"ProvenanceComposition\.effect_hash_chain_record"):
        validate_hardware_rd_metrology_hse_contract(tmp_path)


def _valid_p6_mv_cable_splice_gate(
    *,
    standards: list[str] | None = None,
    test_environment: str = "FIELD_QUALIFIED_ACCREDITED",
    field_qualification_claimed: bool = True,
    field_qualification_verified: bool = True,
) -> dict[str, Any]:
    """Constrói bloco P6 válido para emendas de cabos de média tensão (Mingotti 2025)."""
    return {
        "protocol_stage": "P6",
        "domain_id": "H04",
        "literature_lock_ref": "MINGOTTI_2025",
        "applicable_normative_standards": (
            list(standards) if standards is not None else ["IEEE_STD_404_2022", "IEC_60502_4"]
        ),
        "test_environment": test_environment,
        "bench_test_counts_as_field_qualification": False,
        "field_qualification_claimed": field_qualification_claimed,
        "field_qualification_verified": field_qualification_verified,
    }


def test_p6_mv_cable_splice_standards_require_field_qualification() -> None:
    """Valida a trava Mingotti 2025 (P6, IEEE Std 404-2022 / IEC 60502-4) e paridade cruzada."""
    schema, registry = _load_schema_and_registry(REPO_ROOT)
    cal_schema = json.loads(
        (REPO_ROOT / CALIBRATION_PROFILES_SCHEMA_REL_PATH).read_text(encoding="utf-8")
    )

    _require(
        "HWRD-I11-P6-MV-CABLE-SPLICE-FIELD-QUALIFICATION-LOCK"
        in schema["x-arkhe-contract"]["invariants"],
        'Falha de asserção de contrato: "HWRD-I11-P6-MV-CABLE-SPLICE-FIELD-QUALIFICATION-LOCK" '
        'ausente em schema["x-arkhe-contract"]["invariants"]',
    )
    mirrored = schema["x-arkhe-contract"]["p6_field_vs_bench_locks"][
        "mingotti_2025_mv_cable_splice"
    ]
    _require(
        mirrored["protocol_stage"] == "P6",
        'Falha de asserção de contrato: mirrored["protocol_stage"] == "P6"',
    )
    _require(
        mirrored["mirrored_domain_id"] == "H04",
        'Falha de asserção de contrato: mirrored["mirrored_domain_id"] == "H04"',
    )
    _require(
        mirrored["mirrored_literature_classification"] == "MINGOTTI_2025",
        'Falha de asserção de contrato: mirrored["mirrored_literature_classification"] == "MINGOTTI_2025"',
    )
    _require(
        mirrored["normative_standards"] == ["IEEE_STD_404_2022", "IEC_60502_4"],
        'Falha de asserção de contrato: mirrored["normative_standards"] == ["IEEE_STD_404_2022", "IEC_60502_4"]',
    )
    _require(
        mirrored["bench_test_counts_as_field_qualification"] is False,
        'Falha de asserção de contrato: mirrored["bench_test_counts_as_field_qualification"] is False',
    )
    _require(
        mirrored["requires_accredited_field_qualification"] is True,
        'Falha de asserção de contrato: mirrored["requires_accredited_field_qualification"] is True',
    )

    # Consistência cruzada com ARKHE-HARDWARE-CALIBRATION-DOMAIN-PROFILES-v0.1.schema.json
    _require(
        mirrored["mirrored_from_contract_id"] == cal_schema["$id"],
        'Falha de asserção de contrato: mirrored["mirrored_from_contract_id"] == cal_schema["$id"]',
    )
    cal_lit_classes = {
        item["classification"]
        for item in cal_schema["x-arkhe-contract"]["literature_evidence_locks"]["blocked_for_h4_h6"]
    }
    _require(
        mirrored["mirrored_literature_classification"] in cal_lit_classes,
        'Falha de asserção de contrato: mirrored["mirrored_literature_classification"] in cal_lit_classes',
    )

    cal_extrapolation = {
        item["classification"]: item
        for item in cal_schema["x-arkhe-contract"]["extrapolation_risk_locks"]["blocked_for_h4_h6"]
    }
    cal_mingotti = cal_extrapolation[mirrored["mirrored_extrapolation_risk_class"]]
    _require(
        cal_mingotti["affected_domains"] == [mirrored["mirrored_domain_id"]],
        'Falha de asserção de contrato: cal_mingotti["affected_domains"] == [mirrored["mirrored_domain_id"]]',
    )
    _require(
        cal_mingotti["protocol_stage"] == mirrored["protocol_stage"],
        'Falha de asserção de contrato: cal_mingotti["protocol_stage"] == mirrored["protocol_stage"]',
    )
    _require(
        cal_mingotti["normative_standards"] == mirrored["normative_standards"],
        'Falha de asserção de contrato: cal_mingotti["normative_standards"] == mirrored["normative_standards"]',
    )
    _require(
        cal_mingotti["h4_plus_eligible"] is False,
        'Falha de asserção de contrato: cal_mingotti["h4_plus_eligible"] is False',
    )

    # Vetores positivos: IEEE_STD_404_2022, IEC_60502_4 e ambos
    for standards in (
        ["IEEE_STD_404_2022"],
        ["IEC_60502_4"],
        ["IEEE_STD_404_2022", "IEC_60502_4"],
    ):
        bench_only = _valid_hardware_rd_record()
        bench_only["p6_field_qualification_gate"] = _valid_p6_mv_cable_splice_gate(
            standards=standards,
            test_environment="BENCH_ONLY",
            field_qualification_claimed=False,
            field_qualification_verified=False,
        )
        _require(
            validate_record_fail_closed(bench_only, schema, registry) == [],
            f"Falha de asserção de contrato: bench_only válido rejeitado para {standards}",
        )

        field_qualified = _valid_hardware_rd_record()
        field_qualified["p6_field_qualification_gate"] = _valid_p6_mv_cable_splice_gate(
            standards=standards,
            test_environment="FIELD_QUALIFIED_ACCREDITED",
            field_qualification_claimed=True,
            field_qualification_verified=True,
        )
        _require(
            validate_record_fail_closed(field_qualified, schema, registry) == [],
            f"Falha de asserção de contrato: field_qualified válido rejeitado para {standards}",
        )

    # Vetores negativos fail-closed: bancada tentando reivindicar qualificação de campo
    negative_cases: list[tuple[str, dict[str, Any]]] = [
        (
            "bench_only_claims_field_qualification_ieee_404",
            _valid_p6_mv_cable_splice_gate(
                standards=["IEEE_STD_404_2022"],
                test_environment="BENCH_ONLY",
                field_qualification_claimed=True,
                field_qualification_verified=False,
            ),
        ),
        (
            "bench_only_claims_field_qualification_iec_60502_4",
            _valid_p6_mv_cable_splice_gate(
                standards=["IEC_60502_4"],
                test_environment="BENCH_ONLY",
                field_qualification_claimed=True,
                field_qualification_verified=True,
            ),
        ),
        (
            "bench_only_marks_field_verified_true",
            _valid_p6_mv_cable_splice_gate(
                standards=["IEEE_STD_404_2022", "IEC_60502_4"],
                test_environment="BENCH_ONLY",
                field_qualification_claimed=False,
                field_qualification_verified=True,
            ),
        ),
        (
            "bench_test_counts_as_field_qualification_true",
            {
                **_valid_p6_mv_cable_splice_gate(),
                "bench_test_counts_as_field_qualification": True,
            },
        ),
        (
            "field_qualification_claimed_without_verification",
            _valid_p6_mv_cable_splice_gate(
                test_environment="FIELD_QUALIFIED_ACCREDITED",
                field_qualification_claimed=True,
                field_qualification_verified=False,
            ),
        ),
        (
            "empty_normative_standards_rejected",
            _valid_p6_mv_cable_splice_gate(standards=[]),
        ),
        (
            "unknown_normative_standard_rejected",
            _valid_p6_mv_cable_splice_gate(standards=["CUSTOM_BENCH_STD"]),
        ),
        (
            "wrong_protocol_stage_rejected",
            {
                **_valid_p6_mv_cable_splice_gate(),
                "protocol_stage": "P4",
            },
        ),
        (
            "wrong_literature_lock_ref_rejected",
            {
                **_valid_p6_mv_cable_splice_gate(),
                "literature_lock_ref": "ZHAO_2025",
            },
        ),
        (
            "additional_property_inside_p6_gate_rejected",
            {
                **_valid_p6_mv_cable_splice_gate(),
                "waive_field_test": True,
            },
        ),
    ]

    for label, gate_payload in negative_cases:
        candidate = _valid_hardware_rd_record()
        candidate["p6_field_qualification_gate"] = gate_payload
        _require(
            bool(validate_record_fail_closed(candidate, schema, registry)),
            f"FAIL_CLOSED: vetor negativo P6 deveria ser rejeitado ({label})",
        )
