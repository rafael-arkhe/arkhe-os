"""Suíte consumidora fail-closed unificada para ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.

Valida os 5 JSON Schemas Draft 2020-12 consolidados como único SSOT em
`docs/contracts/hardware-evidence/v0.2/`:
- `partner_package.schema.json`
- `calibration-evidence.schema.json`
- `experiment-record.schema.json`
- `digital-twin-package.schema.json`
- `ingestion-receipt.schema.json`

Verifica em modo fail-closed (executada por `.github/workflows/contracts-guard.yml`):
- remoção definitiva do monólito duplicado `ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json`;
- conformidade estrutural Draft 2020-12, fechamento recursivo (`additionalProperties: false`),
  ausência total de floats IEEE-754 (`"type": "number"`) e travas epistêmicas
  `SPECIFIED_DRAFT` / `IMPLEMENTATION_NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED` /
  `SEMANTIC_VALIDATORS=NOT_IMPLEMENTED` / `CRYPTOGRAPHIC_VERIFIER=NOT_IMPLEMENTED`;
- resolução offline de todas as referências `$ref` relativas entre os 5 arquivos
  (via `jsonschema.Draft202012Validator` + `referencing.Registry` quando instalado e
  via avaliador independente em Python stdlib);
- paridade com `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json`
  (`cross_layer_bindings.hardware_evidence_schema`);
- invariantes `HJS-I11..HJS-I15`, `EVD-I01..EVD-I10` e regras semânticas externas
  `SEM-001..SEM-027`;
- roteamento fail-closed `0.1.x` vs `0.2.x` (`REJECT_SCHEMA_VERSION_MISSING`,
  `REJECT_UNSUPPORTED_SCHEMA_VERSION`), fronteira histórica `NetworkEvidenceEnvelopeV01`,
  `MigrationRecord` não destrutivo e todas as 38 mutações adversariais `EVD-T001..EVD-T038`.
"""

from __future__ import annotations

import copy
import json
import re
from collections.abc import Callable
from datetime import datetime
from pathlib import Path
from typing import Any
from urllib.parse import urljoin

import pytest

try:
    from jsonschema import Draft202012Validator, FormatChecker
    from referencing import Registry, Resource
    from referencing.jsonschema import DRAFT202012

    HAS_JSONSCHEMA = True
except ImportError:  # pragma: no cover - fallback offline quando jsonschema não está instalado
    HAS_JSONSCHEMA = False

REPO_ROOT = Path(__file__).resolve().parents[1]
LEGACY_MONOLITH_PATH = REPO_ROOT / "docs/contracts/ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json"
SCHEMA_DIR_REL = Path("docs/contracts/hardware-evidence/v0.2")
SCHEMA_DIR = REPO_ROOT / SCHEMA_DIR_REL
UCF_CATALOG_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json"
UCF_CATALOG_SCHEMA_PATH = REPO_ROOT / "docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json"

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_BASE_ID = "https://arkhe.computer/schemas/hardware-evidence/v0.2/"
EXPECTED_SCHEMA_ID_V01 = "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.1"
EXPECTED_SCHEMA_ID_V02 = "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2"
EXPECTED_SCHEMA_FILES = (
    "partner_package.schema.json",
    "calibration-evidence.schema.json",
    "experiment-record.schema.json",
    "digital-twin-package.schema.json",
    "ingestion-receipt.schema.json",
)
EXPECTED_INVARIANTS = ("HJS-I11", "HJS-I12", "HJS-I13", "HJS-I14", "HJS-I15")
EXPECTED_EVD_INVARIANTS = [f"EVD-I{idx:02d}" for idx in range(1, 11)]
EXPECTED_SEM_RULES = [f"SEM-{idx:03d}" for idx in range(1, 28)]
EXPECTED_NUMERIC_CLASSES = [
    "BoundedInteger",
    "ScientificDecimal",
    "RatioDecimal",
    "EnumValue",
]
FORBIDDEN_PARTNER_CLAIMS = (
    "ACCEPTED",
    "H4",
    "MODEL_VALIDATED",
    "INDEPENDENTLY_REPRODUCED",
    "INDUSTRIALLY_VALIDATED",
)
EXPECTED_NORMATIVE_LOCKS = {
    "SEMANTIC_VALIDATORS": "NOT_IMPLEMENTED",
    "CRYPTOGRAPHIC_VERIFIER": "NOT_IMPLEMENTED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_IMMUTABLE_REFS = {
    "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    "effect": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    "recovery": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
    "provenance": "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
    "hw": "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json",
}

V01_VERSION_RE = re.compile(r"\A0\.1\.[0-9]+\Z")
V02_VERSION_RE = re.compile(r"\A(0\.2\.[0-9]+|arkhe\.hardware_evidence\.[a-z_]+\.v0\.2)\Z")
STRICT_UTC_V01_RE = re.compile(
    r"\A[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z\Z"
)
SCHEMA_VERSION_TO_FILE = {
    "arkhe.hardware_evidence.partner_package.v0.2": "partner_package.schema.json",
    "arkhe.hardware_evidence.calibration_evidence.v0.2": "calibration-evidence.schema.json",
    "arkhe.hardware_evidence.experiment_record.v0.2": "experiment-record.schema.json",
    "arkhe.hardware_evidence.digital_twin_package.v0.2": "digital-twin-package.schema.json",
    "arkhe.hardware_evidence.ingestion_receipt.v0.2": "ingestion-receipt.schema.json",
}

DIGEST_A = "sha256:" + ("a" * 64)
DIGEST_B = "sha256:" + ("b" * 64)
DIGEST_C = "blake3:" + ("c" * 64)
DIGEST_D = "sha256:" + ("d" * 64)
DIGEST_E = "sha256:" + ("e" * 64)


def _require(condition: bool, message: str) -> None:
    """Asserção explícita imune a `PYTHONOPTIMIZE=1` (`-O`)."""
    if not condition:
        raise AssertionError(message)


def _load_all_schemas() -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    for filename in EXPECTED_SCHEMA_FILES:
        path = SCHEMA_DIR / filename
        _require(path.is_file(), f"FAIL_CLOSED: schema ausente em {path}")
        schemas[filename] = json.loads(path.read_text(encoding="utf-8"))
    return schemas


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not STRICT_UTC_V01_RE.fullmatch(value):
        return None
    # Python datetime.fromisoformat suporta até 6 dígitos fracionários; truncamos
    # nanossegundos apenas após o regex confirmar formato sintático completo.
    base = value[:-1]
    if "." in base:
        head, frac = base.split(".", 1)
        base = f"{head}.{frac[:6]}"
    try:
        return datetime.fromisoformat(base + "+00:00")
    except ValueError:
        return None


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
        return set(left.keys()) == set(right.keys()) and all(
            _json_equal(left[k], right[k]) for k in left
        )
    return bool(left == right)


def _matches_type(value: Any, expected: str) -> bool:
    if expected == "null":
        return value is None
    if expected == "boolean":
        return isinstance(value, bool)
    if expected == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if expected == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if expected == "string":
        return isinstance(value, str)
    if expected == "array":
        return isinstance(value, list)
    if expected == "object":
        return isinstance(value, dict)
    return False


def _resolve_pointer(doc: dict[str, Any], pointer: str) -> dict[str, Any]:
    if not pointer.startswith("#/"):
        raise ValueError(f"FAIL_CLOSED: ponteiro JSON inválido: {pointer!r}")
    curr: Any = doc
    for raw_part in pointer[2:].split("/"):
        part = raw_part.replace("~1", "/").replace("~0", "~")
        if not isinstance(curr, dict) or part not in curr:
            raise ValueError(f"FAIL_CLOSED: ponteiro inexistente: {pointer!r}")
        curr = curr[part]
    if not isinstance(curr, dict):
        raise ValueError(f"FAIL_CLOSED: alvo não é objeto de schema: {pointer!r}")
    return curr


def _resolve_ref(
    ref: str,
    current_schema: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    if ref.startswith("#/"):
        return _resolve_pointer(current_schema, ref), current_schema
    base_id = current_schema["$id"]
    target_uri, _, fragment = ref.partition("#")
    resolved_uri = urljoin(base_id, target_uri)
    if resolved_uri not in by_id:
        raise ValueError(
            f"FAIL_CLOSED: referência externa não resolvida: {ref!r} -> {resolved_uri}"
        )
    target_doc = by_id[resolved_uri]
    if not fragment:
        return target_doc, target_doc
    return _resolve_pointer(target_doc, f"#{fragment}"), target_doc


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


def _stdlib_evaluate(
    instance: Any,
    subschema: dict[str, Any],
    *,
    current_doc: dict[str, Any],
    by_id: dict[str, dict[str, Any]],
    path: str = "$",
) -> list[str]:
    errors: list[str] = []

    if "$ref" in subschema:
        target_schema, target_doc = _resolve_ref(subschema["$ref"], current_doc, by_id)
        errors.extend(
            _stdlib_evaluate(
                instance, target_schema, current_doc=target_doc, by_id=by_id, path=path
            )
        )

    if "const" in subschema and not _json_equal(instance, subschema["const"]):
        errors.append(f"{path}: esperado const {subschema['const']!r}, obtido {instance!r}")

    if "enum" in subschema and not any(_json_equal(instance, opt) for opt in subschema["enum"]):
        errors.append(f"{path}: valor {instance!r} fora do enum permitido")

    if "type" in subschema and not _matches_type(instance, subschema["type"]):
        errors.append(
            f"{path}: tipo esperado {subschema['type']!r}, obtido {type(instance).__name__}"
        )
        return errors

    if "not" in subschema:
        not_errors = _stdlib_evaluate(
            instance, subschema["not"], current_doc=current_doc, by_id=by_id, path=path
        )
        if not not_errors:
            errors.append(f"{path}: valor violou restrição 'not'")

    if "oneOf" in subschema:
        matches = 0
        for branch in subschema["oneOf"]:
            if not _stdlib_evaluate(
                instance, branch, current_doc=current_doc, by_id=by_id, path=path
            ):
                matches += 1
        if matches != 1:
            errors.append(f"{path}: oneOf exigia exatamente 1 correspondência, obtido {matches}")

    if "allOf" in subschema:
        for branch in subschema["allOf"]:
            errors.extend(
                _stdlib_evaluate(instance, branch, current_doc=current_doc, by_id=by_id, path=path)
            )

    if "if" in subschema:
        cond_errors = _stdlib_evaluate(
            instance, subschema["if"], current_doc=current_doc, by_id=by_id, path=path
        )
        if not cond_errors and "then" in subschema:
            errors.extend(
                _stdlib_evaluate(
                    instance, subschema["then"], current_doc=current_doc, by_id=by_id, path=path
                )
            )

    if isinstance(instance, str):
        if "minLength" in subschema and len(instance) < subschema["minLength"]:
            errors.append(f"{path}: comprimento menor que minLength")
        if "maxLength" in subschema and len(instance) > subschema["maxLength"]:
            errors.append(f"{path}: comprimento maior que maxLength")
        if (
            "pattern" in subschema
            and re.search(_ecma_pattern_to_python(subschema["pattern"]), instance) is None
        ):
            errors.append(f"{path}: string {instance!r} não casa padrão {subschema['pattern']!r}")
        if subschema.get("format") == "date-time" and _parse_strict_rfc3339_utc(instance) is None:
            errors.append(f"{path}: timestamp RFC 3339 UTC inválido: {instance!r}")

    if isinstance(instance, (int, float)) and not isinstance(instance, bool):
        if "minimum" in subschema and instance < subschema["minimum"]:
            errors.append(f"{path}: valor abaixo de minimum")
        if "exclusiveMinimum" in subschema and instance <= subschema["exclusiveMinimum"]:
            errors.append(f"{path}: valor <= exclusiveMinimum")
        if "maximum" in subschema and instance > subschema["maximum"]:
            errors.append(f"{path}: valor acima de maximum")

    if isinstance(instance, list):
        if "minItems" in subschema and len(instance) < subschema["minItems"]:
            errors.append(f"{path}: menos itens que minItems")
        if "maxItems" in subschema and len(instance) > subschema["maxItems"]:
            errors.append(f"{path}: mais itens que maxItems")
        if subschema.get("uniqueItems"):
            for i in range(len(instance)):
                for j in range(i + 1, len(instance)):
                    if _json_equal(instance[i], instance[j]):
                        errors.append(f"{path}: itens duplicados violam uniqueItems")
        if "items" in subschema:
            for idx, item in enumerate(instance):
                errors.extend(
                    _stdlib_evaluate(
                        item,
                        subschema["items"],
                        current_doc=current_doc,
                        by_id=by_id,
                        path=f"{path}[{idx}]",
                    )
                )

    if isinstance(instance, dict):
        props = subschema.get("properties", {})
        for req in subschema.get("required", []):
            if req not in instance:
                errors.append(f"{path}: campo obrigatório ausente: {req!r}")
        if subschema.get("additionalProperties") is False:
            extra = set(instance.keys()) - set(props.keys())
            if extra:
                errors.append(f"{path}: propriedades extras proibidas: {sorted(extra)}")
        for key, val in instance.items():
            if key in props:
                errors.extend(
                    _stdlib_evaluate(
                        val,
                        props[key],
                        current_doc=current_doc,
                        by_id=by_id,
                        path=f"{path}.{key}",
                    )
                )

    return errors


def _validate_cross_field_rules(filename: str, instance: dict[str, Any]) -> list[str]:
    """Regras relacionais normativas (HJS-I12, HJS-I13, EVD-I04, EVD-I07, SEM-014)."""
    errors: list[str] = []

    def _check_bounded_integers(node: Any, path: str = "$") -> None:
        if isinstance(node, dict):
            if node.get("numeric_class") == "BoundedInteger":
                val = node.get("value")
                lo = node.get("min_inclusive")
                hi = node.get("max_inclusive")
                if (
                    isinstance(val, int)
                    and not isinstance(val, bool)
                    and isinstance(lo, int)
                    and not isinstance(lo, bool)
                    and isinstance(hi, int)
                    and not isinstance(hi, bool)
                    and not (lo <= val <= hi)
                ):
                    errors.append(
                        f"REJECT_BOUNDED_INTEGER_OUT_OF_RANGE em {path}: {val} fora de [{lo}, {hi}]"
                    )
            for key, child in node.items():
                _check_bounded_integers(child, f"{path}.{key}")
        elif isinstance(node, list):
            for idx, child in enumerate(node):
                _check_bounded_integers(child, f"{path}[{idx}]")

    _check_bounded_integers(instance)

    if filename == "partner_package.schema.json":
        partner_id = instance.get("partner_identity", {}).get("partner_entity_id")
        verifier_id = instance.get("independent_verifier_entity_id")
        if partner_id and verifier_id and partner_id == verifier_id:
            errors.append(
                "HJS-I12: partner_entity_id não pode coincidir com independent_verifier_entity_id"
            )

    if filename == "calibration-evidence.schema.json":
        start = _parse_strict_rfc3339_utc(instance.get("calibrated_at_utc", ""))
        end = _parse_strict_rfc3339_utc(instance.get("calibration_valid_until_utc", ""))
        if start and end and end <= start:
            errors.append(
                "HJS-I13: calibration_valid_until_utc deve ser posterior a calibrated_at_utc"
            )

    if filename == "experiment-record.schema.json":
        executor = instance.get("executor_entity_id")
        verifier = instance.get("independent_verifier_entity_id")
        partner = instance.get("partner_package_ref", {}).get("partner_entity_id")
        if executor and verifier and executor == verifier:
            errors.append(
                "HJS-I12: executor_entity_id não pode coincidir com independent_verifier_entity_id"
            )
        if partner and verifier and partner == verifier:
            errors.append(
                "HJS-I12: partner_entity_id não pode coincidir com independent_verifier_entity_id"
            )
        recorded = _parse_strict_rfc3339_utc(instance.get("recorded_at_utc", ""))
        if recorded:
            for cal_ref in instance.get("calibration_evidence_refs", []):
                valid_until = _parse_strict_rfc3339_utc(
                    cal_ref.get("calibration_valid_until_utc", "")
                )
                if valid_until and recorded > valid_until:
                    errors.append("HJS-I13: calibração expirada na data recorded_at_utc")

        raw = instance.get("raw_data", {})
        proc = instance.get("processed_data", {})
        if isinstance(raw, dict) and isinstance(proc, dict):
            if raw.get("dataset_digest") == proc.get("dataset_digest"):
                errors.append(
                    "REJECT_RAW_PROCESSED_CONFLATION: raw_data e processed_data com mesmo digest"
                )
            if raw.get("storage_uri") == proc.get("storage_uri"):
                errors.append(
                    "REJECT_RAW_PROCESSED_CONFLATION: raw_data e processed_data com mesma URI"
                )
            if proc.get("derived_from_raw_digest") != raw.get("dataset_digest"):
                errors.append(
                    "REJECT_PROCESSED_DERIVATION_UNLINKED: derived_from_raw_digest divergente"
                )

    if instance.get("record_type") == "MIGRATION_RECORD":
        if instance.get("source_artifact_digest") == instance.get("target_artifact_digest"):
            errors.append(
                "REJECT_MIGRATION_DIGEST_COLLISION: source_artifact_digest == target_artifact_digest"
            )
    if filename == "ingestion-receipt.schema.json" and isinstance(
        instance.get("migration_record"), dict
    ):
        mig = instance["migration_record"]
        if mig.get("source_artifact_digest") == mig.get("target_artifact_digest"):
            errors.append(
                "REJECT_MIGRATION_DIGEST_COLLISION: source_artifact_digest == target_artifact_digest"
            )

    return errors


def _validate_against_subschema(
    filename: str,
    instance: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
    *,
    def_name: str | None = None,
) -> list[str]:
    by_id = {doc["$id"]: doc for doc in schemas.values()}
    root_schema = schemas[filename]
    target_schema = (
        {"$ref": f"{root_schema['$id']}#/$defs/{def_name}"} if def_name is not None else root_schema
    )
    errors = _stdlib_evaluate(instance, target_schema, current_doc=root_schema, by_id=by_id)

    if HAS_JSONSCHEMA:
        resources = [
            (doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012))
            for doc in schemas.values()
        ]
        registry = Registry().with_resources(resources)
        format_checker = FormatChecker()

        @format_checker.checks("date-time")
        def _check_strict_rfc3339(val: object) -> bool:
            return isinstance(val, str) and _parse_strict_rfc3339_utc(val) is not None

        validator = Draft202012Validator(
            target_schema,
            registry=registry,
            format_checker=format_checker,
        )
        js_errors = [err.message for err in validator.iter_errors(instance)]
        # Garante paridade entre avaliador stdlib e jsonschema Draft 2020-12
        _require(
            bool(errors) == bool(js_errors),
            f"Divergência entre stdlib ({errors}) e jsonschema ({js_errors}) em {filename}",
        )

    errors.extend(_validate_cross_field_rules(filename, instance))
    return errors


def _validate_instance(
    filename: str,
    instance: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> list[str]:
    return _validate_against_subschema(filename, instance, schemas)


def route_and_validate(
    payload: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> tuple[bool, str, list[str]]:
    """Roteador fail-closed por contract_id/schema_id e schema_version (EVD-I03).

    Retorna `(ok, decision_or_profile, errors)`:
    - versão ou identificador ausente -> `(False, "REJECT_SCHEMA_VERSION_MISSING", [...])`
    - versão desconhecida ou divergente -> `(False, "REJECT_UNSUPPORTED_SCHEMA_VERSION", [...])`
    - `0.1.x` válido -> `(True, "v0_1", [])`
    - `0.2.x` / `*.v0.2` válido -> `(True, "v0_2", [])`
    - falha estrutural/relacional -> `(False, "REJECT_STRUCTURAL", [...])`
    """
    schema_version = payload.get("schema_version")
    contract_or_schema_id = payload.get("contract_id") or payload.get("schema_id")

    if not isinstance(schema_version, str) or not schema_version.strip():
        return (
            False,
            "REJECT_SCHEMA_VERSION_MISSING",
            ["schema_version ausente ou vazio"],
        )
    if not isinstance(contract_or_schema_id, str) or not contract_or_schema_id.strip():
        return (
            False,
            "REJECT_SCHEMA_VERSION_MISSING",
            ["contract_id/schema_id ausente ou vazio"],
        )

    if V01_VERSION_RE.fullmatch(schema_version):
        if contract_or_schema_id != EXPECTED_SCHEMA_ID_V01:
            return (
                False,
                "REJECT_UNSUPPORTED_SCHEMA_VERSION",
                [f"schema_id {contract_or_schema_id!r} incompatível com versão {schema_version!r}"],
            )
        errors = _validate_against_subschema(
            "partner_package.schema.json",
            payload,
            schemas,
            def_name="NetworkEvidenceEnvelopeV01",
        )
        if errors:
            return (False, "REJECT_STRUCTURAL", errors)
        return (True, "v0_1", [])

    if V02_VERSION_RE.fullmatch(schema_version):
        if contract_or_schema_id != EXPECTED_SCHEMA_ID_V02:
            return (
                False,
                "REJECT_UNSUPPORTED_SCHEMA_VERSION",
                [
                    f"contract_id {contract_or_schema_id!r} incompatível com versão "
                    f"{schema_version!r}"
                ],
            )
        if payload.get("record_type") == "MIGRATION_RECORD":
            errors = _validate_against_subschema(
                "partner_package.schema.json",
                payload,
                schemas,
                def_name="MigrationRecord",
            )
        elif schema_version in SCHEMA_VERSION_TO_FILE:
            errors = _validate_instance(SCHEMA_VERSION_TO_FILE[schema_version], payload, schemas)
        else:
            return (
                False,
                "REJECT_UNSUPPORTED_SCHEMA_VERSION",
                [f"schema_version v0.2 sem esquema associado: {schema_version!r}"],
            )
        if errors:
            return (False, "REJECT_STRUCTURAL", errors)
        return (True, "v0_2", [])

    return (
        False,
        "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        [f"schema_version não suportada: {schema_version!r}"],
    )


def _base_epistemic_locks() -> dict[str, str]:
    return {
        "epistemic_status": "SPECIFIED_DRAFT",
        "implementation_lock": "IMPLEMENTATION_NOT_AUTHORIZED",
        "freeze_lock": "FREEZE_NOT_AUTHORIZED",
        "physical_tests": "NOT_AUTHORIZED",
        "industrial_validation": "NOT_ESTABLISHED",
        "fail_closed_verdict": "INDETERMINATE",
    }


def _valid_network_envelope_v01() -> dict[str, Any]:
    return {
        "schema_id": EXPECTED_SCHEMA_ID_V01,
        "schema_version": "0.1.0",
        "record_type": "NETWORK_EVIDENCE_ENVELOPE",
        "envelope_id": "env-hw-v01-0001",
        "source_entity_id": "partner:lab-metrology-01",
        "payload_digest": DIGEST_A,
        "opaque_payload_ref": "cas://arkhe-evidence/v01/env-0001.bin",
        "hjs_invariants": list(EXPECTED_INVARIANTS),
        "recorded_at_utc": "2026-12-30T10:00:00Z",
    }


def _valid_migration_record() -> dict[str, Any]:
    return {
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "schema_version": "0.2.0",
        "record_type": "MIGRATION_RECORD",
        "migration_id": "mig-v01-to-v02-0001",
        "source_schema_id": EXPECTED_SCHEMA_ID_V01,
        "source_schema_version": "0.1.0",
        "target_schema_id": EXPECTED_SCHEMA_ID_V02,
        "target_schema_version": "0.2.0",
        "source_artifact_digest": DIGEST_A,
        "target_artifact_digest": DIGEST_E,
        "non_destructive": True,
        "source_artifact_preserved": True,
        "migration_operator_id": "arkhe:ingestion:migrator-01",
        "applied_rules": ["EVD-I04", "SEM-023", "SEM-024"],
        "migrated_at_utc": "2026-12-31T08:30:00.000000000Z",
    }


def _valid_partner_package() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.partner_package.v0.2",
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "partner_package_id": "PKG-H05-2026-0001",
        "partner_identity": {
            "partner_entity_id": "ORG-FOUNDRY-ALPHA",
            "organization_name": "Foundry Alpha Semi",
            "role": "FOUNDRY",
            "declared_jurisdiction": "BR",
        },
        "submission_status": "SUBMITTED_BY_PARTNER",
        "declared_maturity": "H2_LAB_PROTOTYPE_UNVERIFIED",
        "summary": "Pacote submetido pelo parceiro para custódia e verificação externa Arkhe.",
        "independent_verifier_entity_id": "ORG-INDEP-VERIFIER-01",
        "partner_participation_counts_as_independent_validation": False,
        "self_verification_allowed": False,
        "authority_eligible": False,
        "hardware_domain": "H01",
        "hbom_digest": DIGEST_A,
        "package_digest": DIGEST_B,
        "manifest_items": [
            {
                "artifact_path": "hbom/lot-01.json",
                "artifact_kind": "HBOM",
                "digest": DIGEST_A,
                "byte_length": 4096,
            }
        ],
        "custody_chain": [
            {
                "custody_event_id": "CUST-001",
                "custodian_entity_id": "ORG-FOUNDRY-ALPHA",
                "tamper_evident_seal_id": "SEAL-2026-991",
                "recorded_at_utc": "2026-06-01T10:00:00.000000000Z",
                "event_digest": DIGEST_C,
            }
        ],
        "ip_pre_transfer_registration_ref": "IP-REG-2026-001",
        "network_evidence_envelope": {
            "envelope_type": "NETWORK_EVIDENCE_ENVELOPE",
            "envelope_digest": DIGEST_D,
            "canonicalization_profile": "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1",
        },
        "submitted_at_utc": "2026-06-01T12:00:00.123456789Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_calibration_evidence() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.calibration_evidence.v0.2",
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "calibration_evidence_id": "CAL-VNA-2026-0001",
        "instrument_id": "INST-VNA-01",
        "serial_number": "SN-VNA-88421",
        "traceability_standard": "INMETRO_RBC_ISO_IEC_17025",
        "accreditation_body_id": "ORG-INMETRO-CGCRE",
        "calibration_lab_entity_id": "LAB-RBC-042",
        "certificate_id": "CERT-RBC-2026-102",
        "certificate_digest": DIGEST_A,
        "calibrated_at_utc": "2026-01-15T09:00:00.000000000Z",
        "calibration_valid_until_utc": "2027-01-15T09:00:00.000000000Z",
        "calibration_status": "VALID",
        "expired_calibration_fails_closed": True,
        "authority_eligible": False,
        "calibration_mode": {
            "numeric_class": "EnumValue",
            "domain": "calibration.mode",
            "value": "SOLT_2PORT",
        },
        "uncertainty_budget": {
            "measurand": "S21 insertion loss",
            "unit": "dB",
            "expanded_uncertainty_value": {
                "numeric_class": "ScientificDecimal",
                "value": "0.05",
                "unit": "dB",
            },
            "coverage_factor_k": {
                "numeric_class": "ScientificDecimal",
                "value": "2.0",
                "unit": "k_factor",
            },
            "confidence_level_ratio": {
                "numeric_class": "RatioDecimal",
                "value": "0.9545",
            },
            "methodology_ref": "JCGM 100:2008 (GUM)",
        },
        "raw_calibration_log_digest": DIGEST_B,
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_experiment_record() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.experiment_record.v0.2",
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "experiment_record_id": "EXP-H05-2026-0001",
        "protocol_id": "PROTO-BENCH-001",
        "protocol_digest": DIGEST_A,
        "hardware_domain": "H05",
        "evidence_level": "BENCH_TEST",
        "executor_entity_id": "LAB-BENCH-EXEC-01",
        "independent_verifier_entity_id": "ORG-INDEP-VERIFIER-01",
        "self_verification_allowed": False,
        "simulation_counts_as_physical_evidence": False,
        "authority_eligible": False,
        "partner_package_ref": {
            "partner_package_id": "PKG-H05-2026-0001",
            "partner_entity_id": "ORG-FOUNDRY-ALPHA",
            "package_digest": DIGEST_B,
        },
        "calibration_evidence_refs": [
            {
                "calibration_evidence_id": "CAL-VNA-2026-0001",
                "instrument_id": "INST-VNA-01",
                "certificate_digest": DIGEST_A,
                "calibration_valid_until_utc": "2027-01-15T09:00:00.000000000Z",
            }
        ],
        "hse_clearance_ref": "HSE-LOCK-PHASE0-NOT-ESTABLISHED",
        "environmental_conditions": {
            "ambient_temperature_c": {
                "numeric_class": "ScientificDecimal",
                "value": "23.0",
                "unit": "degC",
            },
            "relative_humidity_ratio": {
                "numeric_class": "RatioDecimal",
                "value": "0.45",
            },
            "atmospheric_pressure_kpa": {
                "numeric_class": "ScientificDecimal",
                "value": "101.3",
                "unit": "kPa",
            },
        },
        "raw_data_digest": DIGEST_C,
        "raw_data": {
            "dataset_id": "raw-exp-0001",
            "dataset_digest": DIGEST_C,
            "storage_uri": "arkhe-vault://raw/exp-0001/capture.bin",
            "captured_at_utc": "2026-06-02T14:25:00.000000001Z",
            "sample_count": {
                "numeric_class": "BoundedInteger",
                "value": 4096,
                "min_inclusive": 1,
                "max_inclusive": 1000000,
                "unit": "samples",
            },
            "immutable": True,
            "post_processed": False,
        },
        "processed_data": {
            "dataset_id": "proc-exp-0001",
            "dataset_digest": DIGEST_D,
            "derived_from_raw_digest": DIGEST_C,
            "storage_uri": "arkhe-vault://processed/exp-0001/spectrum.parquet",
            "processing_pipeline_ref": "pipeline:arkhe-dsp-v0.2.0",
            "processed_at_utc": "2026-06-02T14:28:00.500000000Z",
            "derived_metrics": [
                {
                    "metric_id": "insertion_loss_db",
                    "measurement": {
                        "numeric_class": "ScientificDecimal",
                        "value": "-0.42",
                        "unit": "dB",
                    },
                },
                {
                    "metric_id": "signal_completeness",
                    "measurement": {
                        "numeric_class": "RatioDecimal",
                        "value": "0.9985",
                    },
                },
            ],
        },
        "recorded_at_utc": "2026-06-02T14:30:00.000000000Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_digital_twin_package() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.digital_twin_package.v0.2",
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "digital_twin_package_id": "DTW-H02-2026-0001",
        "model_id": "MODEL-CPO-WAVEGUIDE",
        "model_version": "v0.2.0",
        "hardware_domain": "H02",
        "simulation_domain": "PHOTONIC",
        "solver_fingerprint": DIGEST_A,
        "input_parameters_digest": DIGEST_B,
        "output_artifact_digest": DIGEST_C,
        "uncertainty_budget": {
            "measurand": "Effective refractive index",
            "unit": "dimensionless",
            "expanded_uncertainty_value": {
                "numeric_class": "ScientificDecimal",
                "value": "0.002",
                "unit": "dimensionless",
            },
            "coverage_factor_k": {
                "numeric_class": "ScientificDecimal",
                "value": "2.0",
                "unit": "k_factor",
            },
            "confidence_level_ratio": {
                "numeric_class": "RatioDecimal",
                "value": "0.95",
            },
            "methodology_ref": "ASME V&V 20",
        },
        "preregistration": {
            "preregistration_id": "prereg-v02-0001",
            "preregistration_digest": DIGEST_D,
            "preregistered_at_utc": "2026-06-01T18:00:00.000000000Z",
            "prospective_only": True,
            "registered_before_experiment": True,
            "target_experiment_ref": "EXP-H05-2026-0001",
            "predicted_observables": [
                {
                    "metric_id": "predicted_insertion_loss_db",
                    "measurement": {
                        "numeric_class": "ScientificDecimal",
                        "value": "-0.45",
                        "unit": "dB",
                    },
                }
            ],
        },
        "summary": "Pré-registro prospectivo do gêmeo digital aguardando avaliação independente.",
        "vvuq_status": "VERIFIED_NUMERICALLY",
        "counts_as_physical_hardware_evidence": False,
        "authorizes_fabrication_or_energization": False,
        "authority_eligible": False,
        "referenced_experiment_record_ids": ["EXP-H05-2026-0001"],
        "generated_at_utc": "2026-06-03T11:00:00.987654321Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_ingestion_receipt() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.ingestion_receipt.v0.2",
        "contract_id": EXPECTED_SCHEMA_ID_V02,
        "ingestion_receipt_id": "RCPT-2026-0001",
        "issuer_id": "arkhe:ingestion:authority-node-01",
        "issuer_authority_role": "ARKHE_INGESTION_AUTHORITY",
        "partner_issuable": False,
        "envelope_type": "NETWORK_EVIDENCE_ENVELOPE",
        "ucf_protocol_id": "UCF-NET-001",
        "canonicalization_profile": "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1",
        "provenance_hash_chain_profile": "AOS-EFFECT-HASH-1",
        "ingested_artifact_kind": "EXPERIMENT_RECORD",
        "ingested_artifact_ref": {
            "experiment_record_id": "EXP-H05-2026-0001",
            "protocol_digest": DIGEST_A,
            "raw_data_digest": DIGEST_C,
        },
        "ingested_artifact_digest": DIGEST_C,
        "envelope_digest": DIGEST_D,
        "previous_receipt_digest": DIGEST_A,
        "integrity_status": "INTACT",
        "trust_status": "NO_ANCHOR",
        "ingestion_verdict": "ACCEPTED_FOR_AUDIT",
        "fail_closed_verdict": "INDETERMINATE",
        "authority_eligible": False,
        "enforced_invariants": list(EXPECTED_INVARIANTS),
        "received_at_utc": "2026-06-03T15:00:00.000000123Z",
        "migration_record": _valid_migration_record(),
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _mutate(
    factory: Callable[[], dict[str, Any]],
    mutator: Callable[[dict[str, Any]], None],
) -> dict[str, Any]:
    doc = copy.deepcopy(factory())
    mutator(doc)
    return doc


def _build_adversarial_mutations() -> list[tuple[str, dict[str, Any], str]]:
    """Constrói exatamente as 38 mutações adversariais EVD-T001..EVD-T038."""
    return [
        # Roteamento fail-closed (EVD-T001..EVD-T006)
        (
            "EVD-T001",
            _mutate(_valid_partner_package, lambda d: d.pop("schema_version")),
            "REJECT_SCHEMA_VERSION_MISSING",
        ),
        (
            "EVD-T002",
            _mutate(_valid_partner_package, lambda d: d.pop("contract_id")),
            "REJECT_SCHEMA_VERSION_MISSING",
        ),
        (
            "EVD-T003",
            _mutate(_valid_partner_package, lambda d: d.__setitem__("schema_version", "0.3.0")),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T004",
            _mutate(_valid_partner_package, lambda d: d.__setitem__("schema_version", "1.0.0")),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T005",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("contract_id", EXPECTED_SCHEMA_ID_V01),
            ),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        (
            "EVD-T006",
            _mutate(
                _valid_network_envelope_v01,
                lambda d: d.__setitem__("schema_id", EXPECTED_SCHEMA_ID_V02),
            ),
            "REJECT_UNSUPPORTED_SCHEMA_VERSION",
        ),
        # Fronteira de autoridade do parceiro (EVD-T007..EVD-T016)
        (
            "EVD-T007",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("submission_status", "ACCEPTED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T008",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("declared_maturity", "H4"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T009",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("submission_status", "MODEL_VALIDATED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T010",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("declared_maturity", "INDEPENDENTLY_REPRODUCED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T011",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("declared_maturity", "INDUSTRIALLY_VALIDATED"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T012",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("summary", "Resultado ACCEPTED e pronto para H4."),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T013",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("authority_eligible", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T014",
            _mutate(
                _valid_ingestion_receipt,
                lambda d: d.__setitem__("issuer_id", "partner:foundry-alpha"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T015",
            _mutate(
                _valid_ingestion_receipt,
                lambda d: d.__setitem__("partner_issuable", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T016",
            _mutate(
                _valid_ingestion_receipt,
                lambda d: d.__setitem__("issuer_authority_role", "PARTNER_SELF_ISSUER"),
            ),
            "REJECT_STRUCTURAL",
        ),
        # ExperimentRecord: separação raw_data vs processed_data (EVD-T017..EVD-T021)
        (
            "EVD-T017",
            _mutate(_valid_experiment_record, lambda d: d.pop("raw_data")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T018",
            _mutate(_valid_experiment_record, lambda d: d.pop("processed_data")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T019",
            _mutate(
                _valid_experiment_record,
                lambda d: d["raw_data"].__setitem__("post_processed", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T020",
            _mutate(
                _valid_experiment_record,
                lambda d: d["processed_data"].__setitem__("dataset_digest", DIGEST_C),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T021",
            _mutate(
                _valid_experiment_record,
                lambda d: d["processed_data"].__setitem__("derived_from_raw_digest", DIGEST_E),
            ),
            "REJECT_STRUCTURAL",
        ),
        # DigitalTwinPackage: Preregistration prospectiva separada (EVD-T022..EVD-T025)
        (
            "EVD-T022",
            _mutate(_valid_digital_twin_package, lambda d: d.pop("preregistration")),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T023",
            _mutate(
                _valid_digital_twin_package,
                lambda d: d["preregistration"].__setitem__("prospective_only", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T024",
            _mutate(
                _valid_digital_twin_package,
                lambda d: d["preregistration"].__setitem__("registered_before_experiment", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T025",
            _mutate(
                _valid_digital_twin_package,
                lambda d: d.__setitem__("summary", "Gêmeo digital MODEL_VALIDATED internamente."),
            ),
            "REJECT_STRUCTURAL",
        ),
        # 4 classes numéricas v0.2 (EVD-T026..EVD-T031)
        (
            "EVD-T026",
            _mutate(
                _valid_experiment_record,
                lambda d: d["raw_data"]["sample_count"].__setitem__("value", 2.5),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T027",
            _mutate(
                _valid_experiment_record,
                lambda d: d["raw_data"]["sample_count"].__setitem__("value", True),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T028",
            _mutate(
                _valid_experiment_record,
                lambda d: d["raw_data"]["sample_count"].__setitem__("value", 9999999),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T029",
            _mutate(
                _valid_calibration_evidence,
                lambda d: d["uncertainty_budget"]["expanded_uncertainty_value"].__setitem__(
                    "value", "NaN"
                ),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T030",
            _mutate(
                _valid_calibration_evidence,
                lambda d: d["uncertainty_budget"]["confidence_level_ratio"].__setitem__(
                    "value", "1.05"
                ),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T031",
            _mutate(
                _valid_calibration_evidence,
                lambda d: d["calibration_mode"].__setitem__("value", ""),
            ),
            "REJECT_STRUCTURAL",
        ),
        # Timestamps UTC YYYY-MM-DDTHH:mm:ss.fffffffffZ (EVD-T032..EVD-T034)
        (
            "EVD-T032",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("submitted_at_utc", "2026-12-31T08:00:00Z"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T033",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("submitted_at_utc", "2026-12-31T08:00:00.123456789+00:00"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T034",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("submitted_at_utc", "2026-02-30T08:00:00.123456789Z"),
            ),
            "REJECT_STRUCTURAL",
        ),
        # MigrationRecord não destrutivo, objetos fechados e fronteira v0.1 (EVD-T035..EVD-T038)
        (
            "EVD-T035",
            _mutate(
                _valid_migration_record,
                lambda d: d.__setitem__("non_destructive", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T036",
            _mutate(
                _valid_migration_record,
                lambda d: d.__setitem__("source_artifact_preserved", False),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T037",
            _mutate(
                _valid_partner_package,
                lambda d: d.__setitem__("unexpected_extra_field", "bypass"),
            ),
            "REJECT_STRUCTURAL",
        ),
        (
            "EVD-T038",
            _mutate(
                _valid_network_envelope_v01,
                lambda d: d.__setitem__("hjs_invariants", ["HJS-I11", "HJS-I12"]),
            ),
            "REJECT_STRUCTURAL",
        ),
    ]


def _assert_recursive_closed_objects(
    node: Any, path: str = "$", *, in_conditional: bool = False
) -> None:
    if isinstance(node, dict):
        if not in_conditional and (node.get("type") == "object" or "properties" in node):
            _require(
                node.get("additionalProperties") is False,
                f"FAIL_CLOSED: objeto sem additionalProperties=false em {path}",
            )
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_recursive_closed_objects(
                value,
                f"{path}.{key}",
                in_conditional=in_conditional or key in ("if", "then", "else"),
            )
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_recursive_closed_objects(item, f"{path}[{idx}]", in_conditional=in_conditional)


def _assert_no_ieee754_number_type(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
            raise AssertionError(f"FAIL_CLOSED: tipo float IEEE-754 ('number') proibido em {path}")
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_no_ieee754_number_type(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_ieee754_number_type(item, f"{path}[{idx}]")


def test_all_five_schemas_exist_and_declare_draft_2020_12_closed_metadata() -> None:
    _require(
        not LEGACY_MONOLITH_PATH.exists(),
        f"FAIL_CLOSED: monólito duplicado deve permanecer removido ({LEGACY_MONOLITH_PATH})",
    )

    schemas = _load_all_schemas()
    actual_files = sorted(p.name for p in SCHEMA_DIR.glob("*.schema.json"))
    _require(
        actual_files == sorted(EXPECTED_SCHEMA_FILES),
        "Falha de asserção de contrato: actual_files == sorted(EXPECTED_SCHEMA_FILES)",
    )

    for filename, doc in schemas.items():
        _require(
            doc["$schema"] == EXPECTED_DRAFT,
            'Falha de asserção de contrato: doc["$schema"] == EXPECTED_DRAFT',
        )
        _require(
            doc["$id"] == f"{EXPECTED_BASE_ID}{filename}",
            'Falha de asserção de contrato: doc["$id"] == f"{EXPECTED_BASE_ID}{filename}"',
        )
        _require(doc["type"] == "object", 'Falha de asserção de contrato: doc["type"] == "object"')
        _require(
            doc["additionalProperties"] is False,
            'Falha de asserção de contrato: doc["additionalProperties"] is False',
        )
        _assert_recursive_closed_objects(doc, filename)
        _assert_no_ieee754_number_type(doc, filename)

        meta = doc["x-arkhe-contract"]
        _require(
            meta["contract_id"] == EXPECTED_SCHEMA_ID_V02,
            'Falha de asserção de contrato: meta["contract_id"] == EXPECTED_SCHEMA_ID_V02',
        )
        _require(
            meta["schema_artifact"] == filename,
            'Falha de asserção de contrato: meta["schema_artifact"] == filename',
        )
        _require(
            meta["supersedes"] == EXPECTED_SCHEMA_ID_V01,
            'Falha de asserção de contrato: meta["supersedes"] == EXPECTED_SCHEMA_ID_V01',
        )
        _require(
            meta["epistemic_status"] == "SPECIFIED_DRAFT",
            'Falha de asserção de contrato: meta["epistemic_status"] == "SPECIFIED_DRAFT"',
        )
        _require(
            meta["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED",
            'Falha de asserção de contrato: meta["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED"',
        )
        _require(
            meta["freeze_lock"] == "FREEZE_NOT_AUTHORIZED",
            'Falha de asserção de contrato: meta["freeze_lock"] == "FREEZE_NOT_AUTHORIZED"',
        )
        _require(
            meta["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE",
            'Falha de asserção de contrato: meta["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE"',
        )
        _require(
            meta["canonicalization_profile"] == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1",
            'Falha de asserção de contrato: meta["canonicalization_profile"] == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1"',
        )
        _require(
            meta["parent_canonicalization_profile"] == "AOS-JSON-C14N-1",
            'Falha de asserção de contrato: meta["parent_canonicalization_profile"] == "AOS-JSON-C14N-1"',
        )
        _require(
            meta["normative_locks"] == EXPECTED_NORMATIVE_LOCKS,
            'Falha de asserção de contrato: meta["normative_locks"] == EXPECTED_NORMATIVE_LOCKS',
        )
        _require(
            meta["format_policy"]["date_time_policy"] == "STRICT_RFC3339_UTC_NANOSECOND_REQUIRED",
            'Falha de asserção de contrato: meta["format_policy"]["date_time_policy"] == "STRICT_RFC3339_UTC_NANOSECOND_REQUIRED"',
        )
        _require(
            meta["routing_policy"]["v0_1_schema_id"] == EXPECTED_SCHEMA_ID_V01,
            'Falha de asserção de contrato: meta["routing_policy"]["v0_1_schema_id"] == EXPECTED_SCHEMA_ID_V01',
        )
        _require(
            meta["routing_policy"]["v0_2_schema_id"] == EXPECTED_SCHEMA_ID_V02,
            'Falha de asserção de contrato: meta["routing_policy"]["v0_2_schema_id"] == EXPECTED_SCHEMA_ID_V02',
        )
        _require(
            meta["routing_policy"]["missing_version_rejection_code"]
            == "REJECT_SCHEMA_VERSION_MISSING",
            'Falha de asserção de contrato: meta["routing_policy"]["missing_version_rejection_code"] == "REJECT_SCHEMA_VERSION_MISSING"',
        )
        _require(
            meta["routing_policy"]["unsupported_version_rejection_code"]
            == "REJECT_UNSUPPORTED_SCHEMA_VERSION",
            'Falha de asserção de contrato: meta["routing_policy"]["unsupported_version_rejection_code"] == "REJECT_UNSUPPORTED_SCHEMA_VERSION"',
        )
        _require(
            meta["phase_0_locks"]
            == {
                "PHYSICAL_TESTS": "NOT_AUTHORIZED",
                "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
                "authority_eligible": False,
            },
            'Falha de asserção de contrato: meta["phase_0_locks"] == { "PHYSICAL_TESTS": "NOT_AUTHORIZED", "INDUSTRIAL_VALIDATION": "NOT_ESTA...',
        )

        if HAS_JSONSCHEMA:
            Draft202012Validator.check_schema(doc)

    # Metadados normativos consolidados na âncora partner_package.schema.json
    ingestion_props = schemas["ingestion-receipt.schema.json"]["properties"]
    _require(
        ingestion_props["canonicalization_profile"]["const"]
        == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1",
        'Falha de asserção de contrato: ingestion_props["canonicalization_profile"]["const"] == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-...',
    )
    partner_meta = schemas["partner_package.schema.json"]["x-arkhe-contract"]
    partner_defs = schemas["partner_package.schema.json"]["$defs"]
    _require(
        list(partner_meta["evd_invariants"].keys()) == EXPECTED_EVD_INVARIANTS,
        'Falha de asserção de contrato: list(partner_meta["evd_invariants"].keys()) == EXPECTED_EVD_INVARIANTS',
    )
    sem_rules = partner_meta["external_semantic_rules"]
    _require(
        [rule["id"] for rule in sem_rules] == EXPECTED_SEM_RULES,
        'Falha de asserção de contrato: [rule["id"] for rule in sem_rules] == EXPECTED_SEM_RULES',
    )
    _require(
        all(rule["status"] == "NOT_IMPLEMENTED" for rule in sem_rules),
        'Falha de asserção de contrato: all(rule["status"] == "NOT_IMPLEMENTED" for rule in sem_rules)',
    )
    _require(
        partner_meta["numeric_classes_v02"] == EXPECTED_NUMERIC_CLASSES,
        'Falha de asserção de contrato: partner_meta["numeric_classes_v02"] == EXPECTED_NUMERIC_CLASSES',
    )
    _require(
        partner_meta["timestamp_policy"]["format_label"] == "YYYY-MM-DDTHH:mm:ss.fffffffffZ",
        'Falha de asserção de contrato: partner_meta["timestamp_policy"]["format_label"] == "YYYY-MM-DDTHH:mm:ss.fffffffffZ"',
    )
    _require(
        set(EXPECTED_NUMERIC_CLASSES).issubset(partner_defs.keys()),
        "Falha de asserção de contrato: set(EXPECTED_NUMERIC_CLASSES).issubset(partner_defs.keys())",
    )
    _require(
        {"NetworkEvidenceEnvelopeV01", "MigrationRecord"}.issubset(partner_defs.keys()),
        'Falha de asserção de contrato: {"NetworkEvidenceEnvelopeV01", "MigrationRecord"}.issubset(partner_defs.keys())',
    )


def test_relative_refs_resolve_deterministically_across_all_five_schemas() -> None:
    schemas = _load_all_schemas()
    by_id = {doc["$id"]: doc for doc in schemas.values()}
    relative_refs_found = 0

    def _walk(node: Any, current_doc: dict[str, Any]) -> None:
        nonlocal relative_refs_found
        if isinstance(node, dict):
            if "$ref" in node:
                ref = node["$ref"]
                _require(
                    isinstance(ref, str), "Falha de asserção de contrato: isinstance(ref, str)"
                )
                if ref.startswith("./"):
                    relative_refs_found += 1
                _resolve_ref(ref, current_doc, by_id)
            for value in node.values():
                _walk(value, current_doc)
        elif isinstance(node, list):
            for item in node:
                _walk(item, current_doc)

    for doc in schemas.values():
        _walk(doc, doc)

    _require(relative_refs_found >= 10, "Esperava composição via $ref relativo entre os 5 schemas.")


def test_ucf_protocol_catalog_binding_resolves_to_published_v02_schemas() -> None:
    catalog = json.loads(UCF_CATALOG_PATH.read_text(encoding="utf-8"))
    catalog_schema = json.loads(UCF_CATALOG_SCHEMA_PATH.read_text(encoding="utf-8"))
    binding = catalog["cross_layer_bindings"]["hardware_evidence_schema"]

    _require(
        binding["contract_ref"] == EXPECTED_SCHEMA_ID_V02,
        'Falha de asserção de contrato: binding["contract_ref"] == EXPECTED_SCHEMA_ID_V02',
    )
    _require(
        binding["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE",
        'Falha de asserção de contrato: binding["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE"',
    )
    _require(
        tuple(binding["invariants"]) == EXPECTED_INVARIANTS,
        'Falha de asserção de contrato: tuple(binding["invariants"]) == EXPECTED_INVARIANTS',
    )
    _require(
        binding["schema_dir"] == SCHEMA_DIR_REL.as_posix(),
        'Falha de asserção de contrato: binding["schema_dir"] == SCHEMA_DIR_REL.as_posix()',
    )
    _require(
        tuple(binding["schema_files"]) == EXPECTED_SCHEMA_FILES,
        'Falha de asserção de contrato: tuple(binding["schema_files"]) == EXPECTED_SCHEMA_FILES',
    )

    for filename in binding["schema_files"]:
        _require(
            (REPO_ROOT / binding["schema_dir"] / filename).is_file(),
            'Falha de asserção de contrato: (REPO_ROOT / binding["schema_dir"] / filename).is_file()',
        )

    binding_props = catalog_schema["$defs"]["HardwareEvidenceBinding"]["properties"]
    _require(
        "schema_dir" in binding_props,
        'Falha de asserção de contrato: "schema_dir" in binding_props',
    )
    _require(
        "schema_files" in binding_props,
        'Falha de asserção de contrato: "schema_files" in binding_props',
    )


@pytest.mark.parametrize(
    ("filename", "builder"),
    [
        ("partner_package.schema.json", _valid_partner_package),
        ("calibration-evidence.schema.json", _valid_calibration_evidence),
        ("experiment-record.schema.json", _valid_experiment_record),
        ("digital-twin-package.schema.json", _valid_digital_twin_package),
        ("ingestion-receipt.schema.json", _valid_ingestion_receipt),
    ],
)
def test_canonical_valid_instances_pass_all_five_schemas(filename: str, builder: Any) -> None:
    schemas = _load_all_schemas()
    errors = _validate_instance(filename, builder(), schemas)
    _require(errors == [], f"Instância canônica de {filename} falhou: {errors}")


@pytest.mark.parametrize(
    ("fixture_name", "factory", "expected_profile"),
    [
        ("NetworkEvidenceEnvelopeV01", _valid_network_envelope_v01, "v0_1"),
        ("PartnerPackageV02", _valid_partner_package, "v0_2"),
        ("CalibrationEvidenceV02", _valid_calibration_evidence, "v0_2"),
        ("ExperimentRecordV02", _valid_experiment_record, "v0_2"),
        ("DigitalTwinPackageV02", _valid_digital_twin_package, "v0_2"),
        ("IngestionReceiptV02", _valid_ingestion_receipt, "v0_2"),
        ("MigrationRecordV02", _valid_migration_record, "v0_2"),
    ],
)
def test_v01_v02_routing_and_migration_record_validate(
    fixture_name: str,
    factory: Callable[[], dict[str, Any]],
    expected_profile: str,
) -> None:
    schemas = _load_all_schemas()
    ok, profile, errors = route_and_validate(factory(), schemas)
    _require(ok, f"{fixture_name} deveria passar: {errors}")
    _require(
        profile == expected_profile, "Falha de asserção de contrato: profile == expected_profile"
    )
    _require(errors == [], "Falha de asserção de contrato: errors == []")


@pytest.mark.parametrize(
    ("filename", "builder"),
    [
        ("partner_package.schema.json", _valid_partner_package),
        ("calibration-evidence.schema.json", _valid_calibration_evidence),
        ("experiment-record.schema.json", _valid_experiment_record),
        ("digital-twin-package.schema.json", _valid_digital_twin_package),
        ("ingestion-receipt.schema.json", _valid_ingestion_receipt),
    ],
)
def test_rejects_extra_properties_and_authority_escalation_fail_closed(
    filename: str, builder: Any
) -> None:
    schemas = _load_all_schemas()

    extra = builder()
    extra["unexpected_field"] = True
    _require(
        _validate_instance(filename, extra, schemas),
        "Falha de asserção de contrato: _validate_instance(filename, extra, schemas)",
    )

    auth_escalation = builder()
    auth_escalation["authority_eligible"] = True
    _require(
        _validate_instance(filename, auth_escalation, schemas),
        "Falha de asserção de contrato: _validate_instance(filename, auth_escalation, schemas)",
    )

    freeze_tamper = builder()
    freeze_tamper["epistemic_locks"]["freeze_lock"] = "FROZEN"
    _require(
        _validate_instance(filename, freeze_tamper, schemas),
        "Falha de asserção de contrato: _validate_instance(filename, freeze_tamper, schemas)",
    )


def test_rejects_adversarial_hjs_i11_to_i15_violations_fail_closed() -> None:
    schemas = _load_all_schemas()

    # HJS-I12: parceiro como verificador independente ou AACA
    pkg_same = _valid_partner_package()
    pkg_same["independent_verifier_entity_id"] = pkg_same["partner_identity"]["partner_entity_id"]
    _require(
        _validate_instance("partner_package.schema.json", pkg_same, schemas),
        'Falha de asserção de contrato: _validate_instance("partner_package.schema.json", pkg_same, schemas)',
    )

    pkg_aaca = _valid_partner_package()
    pkg_aaca["independent_verifier_entity_id"] = "AACA-AUDITOR-01"
    _require(
        _validate_instance("partner_package.schema.json", pkg_aaca, schemas),
        'Falha de asserção de contrato: _validate_instance("partner_package.schema.json", pkg_aaca, schemas)',
    )

    # HJS-I13: janela de calibração invertida e timestamp RFC 3339 inexistente
    cal_inverted = _valid_calibration_evidence()
    cal_inverted["calibration_valid_until_utc"] = "2026-01-14T09:00:00.000000000Z"
    _require(
        _validate_instance("calibration-evidence.schema.json", cal_inverted, schemas),
        'Falha de asserção de contrato: _validate_instance("calibration-evidence.schema.json", cal_inverted, schemas)',
    )

    cal_bad_date = _valid_calibration_evidence()
    cal_bad_date["calibrated_at_utc"] = "2026-02-30T09:00:00.000000000Z"
    _require(
        _validate_instance("calibration-evidence.schema.json", cal_bad_date, schemas),
        'Falha de asserção de contrato: _validate_instance("calibration-evidence.schema.json", cal_bad_date, schemas)',
    )

    cal_aaca = _valid_calibration_evidence()
    cal_aaca["calibration_lab_entity_id"] = "LAB-AACA-01"
    _require(
        _validate_instance("calibration-evidence.schema.json", cal_aaca, schemas),
        'Falha de asserção de contrato: _validate_instance("calibration-evidence.schema.json", cal_aaca, schemas)',
    )

    # HJS-I12/I13 em experiment-record: autoverificação e calibração expirada
    exp_self = _valid_experiment_record()
    exp_self["independent_verifier_entity_id"] = exp_self["executor_entity_id"]
    _require(
        _validate_instance("experiment-record.schema.json", exp_self, schemas),
        'Falha de asserção de contrato: _validate_instance("experiment-record.schema.json", exp_self, schemas)',
    )

    exp_expired = _valid_experiment_record()
    exp_expired["calibration_evidence_refs"][0]["calibration_valid_until_utc"] = (
        "2026-06-01T00:00:00.000000000Z"
    )
    _require(
        _validate_instance("experiment-record.schema.json", exp_expired, schemas),
        'Falha de asserção de contrato: _validate_instance("experiment-record.schema.json", exp_expired, schemas)',
    )

    # HJS-I14: gêmeo digital promovido a evidência física ou autorização de fabricação
    dt_phys = _valid_digital_twin_package()
    dt_phys["counts_as_physical_hardware_evidence"] = True
    _require(
        _validate_instance("digital-twin-package.schema.json", dt_phys, schemas),
        'Falha de asserção de contrato: _validate_instance("digital-twin-package.schema.json", dt_phys, schemas)',
    )

    dt_fab = _valid_digital_twin_package()
    dt_fab["authorizes_fabrication_or_energization"] = True
    _require(
        _validate_instance("digital-twin-package.schema.json", dt_fab, schemas),
        'Falha de asserção de contrato: _validate_instance("digital-twin-package.schema.json", dt_fab, schemas)',
    )

    # HJS-I15: integridade ALTERED aceita para auditoria ou envelope_type inválido
    rcpt_altered = _valid_ingestion_receipt()
    rcpt_altered["integrity_status"] = "ALTERED"
    rcpt_altered["ingestion_verdict"] = "ACCEPTED_FOR_AUDIT"
    _require(
        _validate_instance("ingestion-receipt.schema.json", rcpt_altered, schemas),
        'Falha de asserção de contrato: _validate_instance("ingestion-receipt.schema.json", rcpt_altered, schemas)',
    )

    rcpt_bad_env = _valid_ingestion_receipt()
    rcpt_bad_env["envelope_type"] = "RAW_TELEMETRY"
    _require(
        _validate_instance("ingestion-receipt.schema.json", rcpt_bad_env, schemas),
        'Falha de asserção de contrato: _validate_instance("ingestion-receipt.schema.json", rcpt_bad_env, schemas)',
    )

    rcpt_legacy_c14n = _valid_ingestion_receipt()
    rcpt_legacy_c14n["canonicalization_profile"] = "AOS-JSON-C14N-1"
    _require(
        _validate_instance("ingestion-receipt.schema.json", rcpt_legacy_c14n, schemas),
        'Falha de asserção de contrato: _validate_instance("ingestion-receipt.schema.json", rcpt_legacy_c14n, schemas)',
    )

    # EVD-I04/SEM-024: colisão de digests em MigrationRecord
    mig_collision = _valid_migration_record()
    mig_collision["target_artifact_digest"] = mig_collision["source_artifact_digest"]
    ok_mig, code_mig, _ = route_and_validate(mig_collision, schemas)
    _require(
        not ok_mig and code_mig == "REJECT_STRUCTURAL",
        'Falha de asserção de contrato: not ok_mig and code_mig == "REJECT_STRUCTURAL"',
    )


def test_partner_authority_boundary_blocks_all_forbidden_claims() -> None:
    schemas = _load_all_schemas()
    for forbidden in FORBIDDEN_PARTNER_CLAIMS:
        mutated_status = _mutate(
            _valid_partner_package,
            lambda d, tok=forbidden: d.__setitem__("submission_status", tok),
        )
        ok, code, _ = route_and_validate(mutated_status, schemas)
        _require(not ok and code == "REJECT_STRUCTURAL", f"Parceiro não pode declarar {forbidden}")

        mutated_maturity = _mutate(
            _valid_partner_package,
            lambda d, tok=forbidden: d.__setitem__("declared_maturity", tok),
        )
        ok_m, code_m, _ = route_and_validate(mutated_maturity, schemas)
        _require(
            not ok_m and code_m == "REJECT_STRUCTURAL", f"Parceiro não pode declarar {forbidden}"
        )


@pytest.mark.parametrize(
    ("case_id", "payload", "expected_code"),
    _build_adversarial_mutations(),
    ids=[case_id for case_id, _, _ in _build_adversarial_mutations()],
)
def test_adversarial_mutations_evd_t001_to_t038_rejected(
    case_id: str,
    payload: dict[str, Any],
    expected_code: str,
) -> None:
    """Cada mutação adversarial EVD-T001..EVD-T038 deve falhar fechada com o código esperado."""
    schemas = _load_all_schemas()
    ok, code, errors = route_and_validate(payload, schemas)
    _require(not ok, f"{case_id}: mutação adversarial aceita indevidamente")
    _require(
        code == expected_code, f"{case_id}: esperado {expected_code}, obtido {code} ({errors})"
    )


def test_partner_package_digest_description_references_hardware_canonicalization_profile() -> None:
    """Garante que partner_package.schema.json referencia ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1 em package_digest."""
    schemas = _load_all_schemas()
    desc = schemas["partner_package.schema.json"]["properties"]["package_digest"]["description"]
    _require(
        "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1" in desc,
        f"package_digest.description deve referenciar ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1: {desc!r}",
    )


def test_trailing_newline_rejected_in_evidence_and_verifier_regexes() -> None:
    """Teste negativo fail-closed: rejeita '\\n' final em regexes de versão/UTC e no fallback stdlib de pattern."""
    schemas = _load_all_schemas()

    _require(V01_VERSION_RE.fullmatch("0.1.0") is not None, "versão v0.1 válida deve casar")
    _require(
        V01_VERSION_RE.fullmatch("0.1.0\n") is None and V01_VERSION_RE.match("0.1.0\n") is None,
        "V01_VERSION_RE deve rejeitar '\\n' final",
    )
    _require(V02_VERSION_RE.fullmatch("0.2.0") is not None, "versão v0.2 válida deve casar")
    _require(
        V02_VERSION_RE.fullmatch("arkhe.hardware_evidence.partner_package.v0.2") is not None,
        "schema_version v0.2 qualificada deve casar",
    )
    _require(
        V02_VERSION_RE.fullmatch("0.2.0\n") is None
        and V02_VERSION_RE.match("0.2.0\n") is None
        and V02_VERSION_RE.fullmatch("arkhe.hardware_evidence.partner_package.v0.2\n") is None
        and V02_VERSION_RE.match("arkhe.hardware_evidence.partner_package.v0.2\n") is None,
        "V02_VERSION_RE deve rejeitar '\\n' final",
    )
    _require(
        STRICT_UTC_V01_RE.fullmatch("2026-04-01T12:00:00Z") is not None
        and _parse_strict_rfc3339_utc("2026-04-01T12:00:00Z") is not None,
        "STRICT_UTC_V01_RE e _parse_strict_rfc3339_utc devem aceitar timestamp UTC válido",
    )
    _require(
        STRICT_UTC_V01_RE.fullmatch("2026-04-01T12:00:00Z\n") is None
        and STRICT_UTC_V01_RE.match("2026-04-01T12:00:00Z\n") is None
        and _parse_strict_rfc3339_utc("2026-04-01T12:00:00Z\n") is None,
        "STRICT_UTC_V01_RE e _parse_strict_rfc3339_utc devem rejeitar '\\n' final",
    )

    mutated = _mutate(
        _valid_partner_package,
        lambda d: d.__setitem__("schema_version", "arkhe.hardware_evidence.partner_package.v0.2\n"),
    )
    for payload in (
        mutated,
        {"schema_id": EXPECTED_SCHEMA_ID_V01, "schema_version": "0.1.0\n"},
        {"contract_id": EXPECTED_SCHEMA_ID_V02, "schema_version": "0.2.0\n"},
        {
            "contract_id": EXPECTED_SCHEMA_ID_V02,
            "schema_version": "arkhe.hardware_evidence.partner_package.v0.2\n",
        },
    ):
        ok, code, _ = route_and_validate(payload, schemas)
        _require(
            not ok and code == "REJECT_UNSUPPORTED_SCHEMA_VERSION",
            f"route_and_validate deve rejeitar schema_version com '\\n' final (obtido ok={ok}, code={code})",
        )

    # Fallback stdlib de subschema["pattern"]: âncora '$' deve ter semântica ECMA-262 (não casar antes de '\n')
    root_schema = schemas["partner_package.schema.json"]
    by_id = {doc["$id"]: doc for doc in schemas.values()}
    hex_schema = {"type": "string", "pattern": "^[0-9a-f]{64}$"}
    _require(
        not _stdlib_evaluate("a" * 64, hex_schema, current_doc=root_schema, by_id=by_id),
        "fallback stdlib deve aceitar hex SHA-256 válido sem '\\n' final",
    )
    _require(
        bool(_stdlib_evaluate("a" * 64 + "\n", hex_schema, current_doc=root_schema, by_id=by_id)),
        "fallback stdlib deve rejeitar '\\n' final em pattern ancorado com '$'",
    )
    escaped_dollar_schema = {"type": "string", "pattern": r"^\$100$"}
    _require(
        not _stdlib_evaluate("$100", escaped_dollar_schema, current_doc=root_schema, by_id=by_id)
        and bool(
            _stdlib_evaluate("$100\n", escaped_dollar_schema, current_doc=root_schema, by_id=by_id)
        ),
        "fallback stdlib deve preservar '\\$' literal e rejeitar '\\n' final em '$'",
    )
    charclass_dollar_schema = {"type": "string", "pattern": r"^[$]+$"}
    _require(
        not _stdlib_evaluate("$$", charclass_dollar_schema, current_doc=root_schema, by_id=by_id)
        and bool(
            _stdlib_evaluate("$$\n", charclass_dollar_schema, current_doc=root_schema, by_id=by_id)
        ),
        "fallback stdlib deve preservar '$' dentro de '[...]' e rejeitar '\\n' final em '$'",
    )


def test_fixed_length_fields_reject_trailing_newline_under_draft202012_validator() -> None:
    """Teste negativo fail-closed: exige minLength/maxLength e rejeita '\\n' final sob Draft202012Validator (v0.2)."""
    schemas = _load_all_schemas()
    partner_schema = schemas["partner_package.schema.json"]
    defs = partner_schema["$defs"]

    prefixed_digest = defs["PrefixedDigest"]
    utc_timestamp = defs["UtcTimestamp"]
    _require(
        prefixed_digest.get("minLength") == 71 and prefixed_digest.get("maxLength") == 71,
        "FAIL_CLOSED: partner_package $defs.PrefixedDigest deve declarar minLength=71 e maxLength=71",
    )
    _require(
        utc_timestamp.get("minLength") == 30 and utc_timestamp.get("maxLength") == 30,
        "FAIL_CLOSED: partner_package $defs.UtcTimestamp deve declarar minLength=30 e maxLength=30",
    )

    if not HAS_JSONSCHEMA:
        return

    digest_validator = Draft202012Validator(prefixed_digest)
    _require(
        digest_validator.is_valid(DIGEST_A) and digest_validator.is_valid(DIGEST_C),
        "Draft202012Validator deve aceitar PrefixedDigest canônico v0.2 (sha256/blake3)",
    )
    for bad_digest in (DIGEST_A + "\n", DIGEST_C + "\n", DIGEST_A[:-1], DIGEST_A + "0"):
        _require(
            not digest_validator.is_valid(bad_digest),
            f"FAIL_CLOSED: Draft202012Validator deve rejeitar PrefixedDigest inválido: {bad_digest!r}",
        )

    # Sem FormatChecker: prova que minLength/maxLength bloqueiam '\n' final no Draft 2020-12 padrão
    valid_ts = "2026-06-01T12:00:00.123456789Z"
    ts_validator = Draft202012Validator(utc_timestamp)
    _require(
        ts_validator.is_valid(valid_ts),
        "Draft202012Validator deve aceitar UtcTimestamp v0.2 canônico (30 chars)",
    )
    for bad_ts in (valid_ts + "\n", valid_ts[:-1], valid_ts + "0"):
        _require(
            not ts_validator.is_valid(bad_ts),
            f"FAIL_CLOSED: Draft202012Validator deve rejeitar UtcTimestamp inválido: {bad_ts!r}",
        )

    resources = [
        (doc["$id"], Resource.from_contents(doc, default_specification=DRAFT202012))
        for doc in schemas.values()
    ]
    registry = Registry().with_resources(resources)
    partner_validator = Draft202012Validator(partner_schema, registry=registry)
    _require(
        partner_validator.is_valid(_valid_partner_package()),
        "Draft202012Validator deve aceitar partner_package v0.2 canônico",
    )

    for field_name, bad_value in (
        ("hbom_digest", DIGEST_A + "\n"),
        ("package_digest", DIGEST_B + "\n"),
        ("submitted_at_utc", valid_ts + "\n"),
    ):
        mutated = _mutate(
            _valid_partner_package,
            lambda d, k=field_name, v=bad_value: d.__setitem__(k, v),
        )
        _require(
            not partner_validator.is_valid(mutated),
            f"FAIL_CLOSED: Draft202012Validator deve rejeitar {field_name} com '\\n' final",
        )
