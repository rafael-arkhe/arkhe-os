"""Suíte consumidora fail-closed para ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.

Valida os 5 JSON Schemas Draft 2020-12 publicados em
`docs/contracts/hardware-evidence/v0.2/`:
- `partner_package.schema.json`
- `calibration-evidence.schema.json`
- `experiment-record.schema.json`
- `digital-twin-package.schema.json`
- `ingestion-receipt.schema.json`

Verifica em modo fail-closed (executada por `.github/workflows/contracts-guard.yml`):
- conformidade estrutural Draft 2020-12, `additionalProperties: false` e travas
  epistêmicas `SPECIFIED_DRAFT` / `IMPLEMENTATION_NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED`;
- resolução offline de todas as referências `$ref` relativas entre os 5 arquivos
  (via `jsonschema.Draft202012Validator` + `referencing.Registry` quando instalado e
  via avaliador independente em Python stdlib);
- paridade com `docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json`
  (`cross_layer_bindings.hardware_evidence_schema`);
- invariantes `HJS-I11..HJS-I15`, incluindo rejeição de campos extras, autoverificação,
  parceiro como verificador, AACA em papéis acreditados, janela de calibração invertida,
  promoção de gêmeo digital a evidência física, timestamp RFC 3339 inválido e
  `integrity_status=ALTERED` com `ingestion_verdict=ACCEPTED_FOR_AUDIT`.
"""

from __future__ import annotations

import copy
import json
import re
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
SCHEMA_DIR_REL = Path("docs/contracts/hardware-evidence/v0.2")
SCHEMA_DIR = REPO_ROOT / SCHEMA_DIR_REL
UCF_CATALOG_PATH = REPO_ROOT / "docs/contracts/ARKHE-OS-UCF-PROTOCOL-CATALOG-v0.1.json"
UCF_CATALOG_SCHEMA_PATH = REPO_ROOT / "docs/contracts/AOS-UCF-PROTOCOL-CATALOG-v0.1.schema.json"
MASTER_SCHEMA_PATH = REPO_ROOT / "docs/contracts/ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json"

EXPECTED_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_BASE_ID = "https://arkhe.computer/schemas/hardware-evidence/v0.2/"
EXPECTED_SCHEMA_FILES = (
    "partner_package.schema.json",
    "calibration-evidence.schema.json",
    "experiment-record.schema.json",
    "digital-twin-package.schema.json",
    "ingestion-receipt.schema.json",
)
EXPECTED_INVARIANTS = ("HJS-I11", "HJS-I12", "HJS-I13", "HJS-I14", "HJS-I15")
EXPECTED_EVD_INVARIANTS = tuple(f"EVD-I{idx:02d}" for idx in range(1, 11))
EXPECTED_UTC_NANO_PATTERN = (
    r"^[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9]\.[0-9]{9}Z$"
)
EXPECTED_IMMUTABLE_REFS = {
    "auth": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    "effect": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    "recovery": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
    "provenance": "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json",
    "hw": "https://arkhe.computer/schemas/aos/v1/AOS-HW-001.schema.json",
}
DIGEST_A = "sha256:" + ("a" * 64)
DIGEST_B = "sha256:" + ("b" * 64)
DIGEST_C = "blake3:" + ("c" * 64)
DIGEST_D = "sha256:" + ("d" * 64)


def _load_all_schemas() -> dict[str, dict[str, Any]]:
    schemas: dict[str, dict[str, Any]] = {}
    for filename in EXPECTED_SCHEMA_FILES:
        path = SCHEMA_DIR / filename
        assert path.is_file(), f"FAIL_CLOSED: schema ausente em {path}"
        schemas[filename] = json.loads(path.read_text(encoding="utf-8"))
    return schemas


def _parse_strict_rfc3339_utc(value: str) -> datetime | None:
    if not isinstance(value, str) or not value.endswith("Z"):
        return None
    try:
        return datetime.fromisoformat(value[:-1] + "+00:00")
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
        if "pattern" in subschema and re.search(subschema["pattern"], instance) is None:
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


def _validate_instance(
    filename: str,
    instance: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
) -> list[str]:
    by_id = {doc["$id"]: doc for doc in schemas.values()}
    schema = schemas[filename]
    errors = _stdlib_evaluate(instance, schema, current_doc=schema, by_id=by_id)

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
            schema,
            registry=registry,
            format_checker=format_checker,
        )
        js_errors = [err.message for err in validator.iter_errors(instance)]
        # Garante paridade entre avaliador stdlib e jsonschema Draft 2020-12
        assert bool(errors) == bool(js_errors), (
            f"Divergência entre stdlib ({errors}) e jsonschema ({js_errors}) em {filename}"
        )

    # Invariantes cross-field normativos (HJS-I12, HJS-I13)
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

    return errors


def _base_epistemic_locks() -> dict[str, str]:
    return {
        "epistemic_status": "SPECIFIED_DRAFT",
        "implementation_lock": "IMPLEMENTATION_NOT_AUTHORIZED",
        "freeze_lock": "FREEZE_NOT_AUTHORIZED",
        "physical_tests": "NOT_AUTHORIZED",
        "industrial_validation": "NOT_ESTABLISHED",
        "fail_closed_verdict": "INDETERMINATE",
    }


def _valid_partner_package() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.partner_package.v0.2",
        "contract_id": "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
        "partner_package_id": "PKG-H05-2026-0001",
        "partner_identity": {
            "partner_entity_id": "ORG-FOUNDRY-ALPHA",
            "organization_name": "Foundry Alpha Semi",
            "role": "FOUNDRY",
            "declared_jurisdiction": "BR",
        },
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
            "canonicalization_profile": "AOS-JSON-C14N-1",
        },
        "submitted_at_utc": "2026-06-01T12:00:00.000000000Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_calibration_evidence() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.calibration_evidence.v0.2",
        "contract_id": "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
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
        "uncertainty_budget": {
            "measurand": "S21 insertion loss",
            "unit": "dB",
            "expanded_uncertainty_value": "0.05",
            "coverage_factor_k": "2",
            "confidence_level_percent": "95.45",
            "methodology_ref": "JCGM 100:2008 (GUM)",
        },
        "raw_calibration_log_digest": DIGEST_B,
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_experiment_record() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.experiment_record.v0.2",
        "contract_id": "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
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
            "ambient_temperature_c": "23",
            "relative_humidity_percent": "45",
            "atmospheric_pressure_kpa": "101.3",
        },
        "raw_data_digest": DIGEST_C,
        "recorded_at_utc": "2026-06-02T14:30:00.000000000Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_digital_twin_package() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.digital_twin_package.v0.2",
        "contract_id": "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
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
            "expanded_uncertainty_value": "0.002",
            "coverage_factor_k": "2",
            "confidence_level_percent": "95",
            "methodology_ref": "ASME V&V 20",
        },
        "vvuq_status": "VERIFIED_NUMERICALLY",
        "counts_as_physical_hardware_evidence": False,
        "authorizes_fabrication_or_energization": False,
        "authority_eligible": False,
        "referenced_experiment_record_ids": ["EXP-H05-2026-0001"],
        "generated_at_utc": "2026-06-03T11:00:00.000000000Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _valid_ingestion_receipt() -> dict[str, Any]:
    return {
        "schema_version": "arkhe.hardware_evidence.ingestion_receipt.v0.2",
        "contract_id": "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2",
        "ingestion_receipt_id": "RCPT-2026-0001",
        "envelope_type": "NETWORK_EVIDENCE_ENVELOPE",
        "ucf_protocol_id": "UCF-NET-001",
        "canonicalization_profile": "AOS-JSON-C14N-1",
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
        "received_at_utc": "2026-06-03T15:00:00.000000000Z",
        "epistemic_locks": _base_epistemic_locks(),
        "immutable_contract_refs": copy.deepcopy(EXPECTED_IMMUTABLE_REFS),
    }


def _assert_no_ieee754_number_and_closed_objects(node: Any, path: str = "$") -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        if node_type == "number" or (isinstance(node_type, list) and "number" in node_type):
            raise AssertionError(f"FAIL_CLOSED: tipo float IEEE-754 ('number') proibido em {path}")
        if node_type == "object":
            assert node.get("additionalProperties") is False, (
                f"FAIL_CLOSED: objeto sem additionalProperties=false em {path}"
            )
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _assert_no_ieee754_number_and_closed_objects(value, f"{path}.{key}")
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _assert_no_ieee754_number_and_closed_objects(item, f"{path}[{idx}]")


def test_all_five_schemas_exist_and_declare_draft_2020_12_closed_metadata() -> None:
    schemas = _load_all_schemas()
    actual_files = sorted(p.name for p in SCHEMA_DIR.glob("*.schema.json"))
    assert actual_files == sorted(EXPECTED_SCHEMA_FILES)

    for filename, doc in schemas.items():
        assert doc["$schema"] == EXPECTED_DRAFT
        assert doc["$id"] == f"{EXPECTED_BASE_ID}{filename}"
        assert doc["type"] == "object"
        assert doc["additionalProperties"] is False
        _assert_no_ieee754_number_and_closed_objects(doc, path=f"${filename}")

        meta = doc["x-arkhe-contract"]
        assert meta["contract_id"] == "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2"
        assert meta["schema_artifact"] == filename
        assert meta["supersedes"] == "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.1"
        assert meta["epistemic_status"] == "SPECIFIED_DRAFT"
        assert meta["implementation_lock"] == "IMPLEMENTATION_NOT_AUTHORIZED"
        assert meta["freeze_lock"] == "FREEZE_NOT_AUTHORIZED"
        assert meta["normative_locks"] == {
            "SEMANTIC_VALIDATORS": "NOT_IMPLEMENTED",
            "CRYPTOGRAPHIC_VERIFIER": "NOT_IMPLEMENTED",
            "IMPLEMENTATION": "NOT_AUTHORIZED",
            "FREEZE": "NOT_AUTHORIZED",
        }
        assert meta["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE"
        assert (
            meta["hardware_canonicalization_profile_ref"]
            == "ARKHE-HARDWARE-CANONICALIZATION-PROFILE-v0.1"
        )
        assert meta["format_policy"]["date_time_policy"] == "STRICT_RFC3339_UTC_NANOSECOND_REQUIRED"
        assert meta["format_policy"]["timestamp_pattern"] == EXPECTED_UTC_NANO_PATTERN
        binding = meta["normative_contract_binding"]
        assert binding["master_schema_ref"] == (
            "docs/contracts/ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2.schema.json"
        )
        assert tuple(binding["evd_invariants"]) == EXPECTED_EVD_INVARIANTS
        assert binding["external_semantic_rules_range"] == "SEM-001..SEM-027"
        assert binding["migration_policy"] == "NON_DESTRUCTIVE_MIGRATION_RECORD_REQUIRED"
        assert binding["migration_record_def"] == "MigrationRecordV02"
        assert meta["phase_0_locks"] == {
            "PHYSICAL_TESTS": "NOT_AUTHORIZED",
            "INDUSTRIAL_VALIDATION": "NOT_ESTABLISHED",
            "authority_eligible": False,
        }

        if HAS_JSONSCHEMA:
            Draft202012Validator.check_schema(doc)

    utc_def = schemas["partner_package.schema.json"]["$defs"]["UtcTimestamp"]
    assert utc_def["pattern"] == EXPECTED_UTC_NANO_PATTERN


def test_relative_refs_resolve_deterministically_across_all_five_schemas() -> None:
    schemas = _load_all_schemas()
    by_id = {doc["$id"]: doc for doc in schemas.values()}
    relative_refs_found = 0

    def _walk(node: Any, current_doc: dict[str, Any]) -> None:
        nonlocal relative_refs_found
        if isinstance(node, dict):
            if "$ref" in node:
                ref = node["$ref"]
                assert isinstance(ref, str)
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

    assert relative_refs_found >= 10, "Esperava composição via $ref relativo entre os 5 schemas."


def test_ucf_protocol_catalog_binding_resolves_to_published_v02_schemas() -> None:
    catalog = json.loads(UCF_CATALOG_PATH.read_text(encoding="utf-8"))
    catalog_schema = json.loads(UCF_CATALOG_SCHEMA_PATH.read_text(encoding="utf-8"))
    binding = catalog["cross_layer_bindings"]["hardware_evidence_schema"]

    assert binding["contract_ref"] == "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.2"
    assert binding["envelope_type"] == "NETWORK_EVIDENCE_ENVELOPE"
    assert tuple(binding["invariants"]) == EXPECTED_INVARIANTS
    assert binding["schema_dir"] == SCHEMA_DIR_REL.as_posix()
    assert tuple(binding["schema_files"]) == EXPECTED_SCHEMA_FILES

    for filename in binding["schema_files"]:
        assert (REPO_ROOT / binding["schema_dir"] / filename).is_file()

    binding_props = catalog_schema["$defs"]["HardwareEvidenceBinding"]["properties"]
    assert "schema_dir" in binding_props
    assert "schema_files" in binding_props

    master_schema = json.loads(MASTER_SCHEMA_PATH.read_text(encoding="utf-8"))
    master_boundary = master_schema["x-arkhe-contract"]["ucf_v01_boundary"]
    assert master_boundary["contract_ref"] == binding["contract_ref"]
    assert master_boundary["historical_contract_ref"] == "ARKHE-HARDWARE-EVIDENCE-SCHEMA-v0.1"
    assert master_boundary["schema_dir"] == binding["schema_dir"]
    assert master_boundary["schema_files"] == binding["schema_files"]
    assert master_boundary["envelope_type"] == binding["envelope_type"]
    assert master_boundary["invariants"] == binding["invariants"]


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
    assert errors == [], f"Instância canônica de {filename} falhou: {errors}"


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
    assert _validate_instance(filename, extra, schemas)

    auth_escalation = builder()
    auth_escalation["authority_eligible"] = True
    assert _validate_instance(filename, auth_escalation, schemas)

    freeze_tamper = builder()
    freeze_tamper["epistemic_locks"]["freeze_lock"] = "FROZEN"
    assert _validate_instance(filename, freeze_tamper, schemas)


def test_rejects_adversarial_hjs_i11_to_i15_violations_fail_closed() -> None:
    schemas = _load_all_schemas()

    # HJS-I12: parceiro como verificador independente ou AACA
    pkg_same = _valid_partner_package()
    pkg_same["independent_verifier_entity_id"] = pkg_same["partner_identity"]["partner_entity_id"]
    assert _validate_instance("partner_package.schema.json", pkg_same, schemas)

    pkg_aaca = _valid_partner_package()
    pkg_aaca["independent_verifier_entity_id"] = "AACA-AUDITOR-01"
    assert _validate_instance("partner_package.schema.json", pkg_aaca, schemas)

    # HJS-I13: janela de calibração invertida e timestamp RFC 3339 inexistente
    cal_inverted = _valid_calibration_evidence()
    cal_inverted["calibration_valid_until_utc"] = "2026-01-14T09:00:00.000000000Z"
    assert _validate_instance("calibration-evidence.schema.json", cal_inverted, schemas)

    cal_bad_date = _valid_calibration_evidence()
    cal_bad_date["calibrated_at_utc"] = "2026-02-30T09:00:00.000000000Z"
    assert _validate_instance("calibration-evidence.schema.json", cal_bad_date, schemas)

    cal_aaca = _valid_calibration_evidence()
    cal_aaca["calibration_lab_entity_id"] = "LAB-AACA-01"
    assert _validate_instance("calibration-evidence.schema.json", cal_aaca, schemas)

    # HJS-I12/I13 em experiment-record: autoverificação e calibração expirada
    exp_self = _valid_experiment_record()
    exp_self["independent_verifier_entity_id"] = exp_self["executor_entity_id"]
    assert _validate_instance("experiment-record.schema.json", exp_self, schemas)

    exp_expired = _valid_experiment_record()
    exp_expired["calibration_evidence_refs"][0]["calibration_valid_until_utc"] = (
        "2026-06-01T00:00:00.000000000Z"
    )
    assert _validate_instance("experiment-record.schema.json", exp_expired, schemas)

    # HJS-I14: gêmeo digital promovido a evidência física ou autorização de fabricação
    dt_phys = _valid_digital_twin_package()
    dt_phys["counts_as_physical_hardware_evidence"] = True
    assert _validate_instance("digital-twin-package.schema.json", dt_phys, schemas)

    dt_fab = _valid_digital_twin_package()
    dt_fab["authorizes_fabrication_or_energization"] = True
    assert _validate_instance("digital-twin-package.schema.json", dt_fab, schemas)

    # HJS-I15: integridade ALTERED aceita para auditoria ou envelope_type inválido
    rcpt_altered = _valid_ingestion_receipt()
    rcpt_altered["integrity_status"] = "ALTERED"
    rcpt_altered["ingestion_verdict"] = "ACCEPTED_FOR_AUDIT"
    assert _validate_instance("ingestion-receipt.schema.json", rcpt_altered, schemas)

    rcpt_bad_env = _valid_ingestion_receipt()
    rcpt_bad_env["envelope_type"] = "RAW_TELEMETRY"
    assert _validate_instance("ingestion-receipt.schema.json", rcpt_bad_env, schemas)


def test_rejects_ieee754_floats_non_canonical_decimals_and_non_nanosecond_utc() -> None:
    schemas = _load_all_schemas()

    # Floats IEEE-754 devem ser rejeitados nos 6 campos numéricos migrados
    for field, bad_float in (
        ("expanded_uncertainty_value", 0.05),
        ("coverage_factor_k", 2.0),
        ("confidence_level_percent", 95.45),
    ):
        cal = _valid_calibration_evidence()
        cal["uncertainty_budget"][field] = bad_float
        assert _validate_instance("calibration-evidence.schema.json", cal, schemas)

    for field, bad_float in (
        ("ambient_temperature_c", 23.0),
        ("relative_humidity_percent", 45.0),
        ("atmospheric_pressure_kpa", 101.3),
    ):
        exp = _valid_experiment_record()
        exp["environmental_conditions"][field] = bad_float
        assert _validate_instance("experiment-record.schema.json", exp, schemas)

    # Strings decimais não canônicas (exponencial, -0, NaN, Infinity, zero à direita)
    for bad_dec in ("1e-2", "1E+2", "-0", "-0.0", "NaN", "Infinity", "-Infinity", "2.0", "01"):
        cal = _valid_calibration_evidence()
        cal["uncertainty_budget"]["expanded_uncertainty_value"] = bad_dec
        assert _validate_instance("calibration-evidence.schema.json", cal, schemas)

    # RatioDecimal fora de [0, 100] ou não canônico
    for bad_ratio in ("-1", "-0", "100.1", "100.0", "95.0", "1e2", "NaN", "Infinity"):
        exp = _valid_experiment_record()
        exp["environmental_conditions"]["relative_humidity_percent"] = bad_ratio
        assert _validate_instance("experiment-record.schema.json", exp, schemas)

    # Temperatura negativa canônica em ScientificDecimal permanece aceita
    exp_cold = _valid_experiment_record()
    exp_cold["environmental_conditions"]["ambient_temperature_c"] = "-40.25"
    assert _validate_instance("experiment-record.schema.json", exp_cold, schemas) == []

    # Timestamps sem exatamente 9 dígitos fracionários UTC são rejeitados
    for bad_ts in (
        "2026-06-01T12:00:00Z",
        "2026-06-01T12:00:00.123Z",
        "2026-06-01T12:00:00.123456Z",
        "2026-06-01T12:00:00.123456789+00:00",
    ):
        pkg = _valid_partner_package()
        pkg["submitted_at_utc"] = bad_ts
        assert _validate_instance("partner_package.schema.json", pkg, schemas)
