#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do envelope de homologação individual Android 17.

Valida envelopes de homologação individual Android 17 QPR2 contra:
- `docs/contracts/android17-homologation-envelope-v0.1.schema.json` (JSON Schema Draft 2020-12
  fechado com `additionalProperties: false` em todos os nós de objeto);
- `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json` (referência estritamente somente
  leitura, propriedade do loop `dHi93Ie89Sc`, sob política `READ_ONLY_NO_MUTATION`).

Impõe em modo fail-closed:
1. Fechamento estrutural (`additionalProperties: false`) e validade Draft 2020-12.
2. Preservação integral das travas epistêmicas (`DEVICE_TARGET_NOT_SELECTED`,
   `HOMOLOGATION_NOT_ESTABLISHED`, `GKI_MODIFICATION_NOT_AUTHORIZED`, `FREEZE_NOT_AUTHORIZED`)
   e neutralidade de hardware (proibição de `Pixel`, `Tensor`, `Snapdragon`, `MediaTek`,
   `GM45K`, `grizzly`, `malibu` enquanto `DEVICE_TARGET_NOT_SELECTED`).
3. Separação estrita de avaliação (`SELF_EVALUATION != INDEPENDENT_VALIDATION`,
   `self_evaluation_equals_independent_validation = false`, `self_certification_forbidden = true`,
   `independent_evaluator_required = true`, rejeição de `evaluator_id == subject_id` e exigência
   de `independent_aaca_verified = true` em domínios `VERIFIED_WITHIN_SCOPE`).
4. Cobertura exata 1:1 sem omissões nem duplicatas dos 16 domínios (`DOM-01..DOM-16`) e das
   18 classes de evidência (`EV-01..EV-18`), com digests SHA-256 não zerados obrigatórios para
   entradas em `COLLECTED` ou `VERIFIED_WITHIN_SCOPE`.
5. Autoteste offline determinístico (`--self-test`) compatível com `python3 -O` (sem `assert` nu).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
import sys
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from _strict_json_f01 import StrictJsonF01Error, loads_strict_json_f01
except ModuleNotFoundError:  # pragma: no cover
    from scripts._strict_json_f01 import StrictJsonF01Error, loads_strict_json_f01

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError, ValidationError

    _HAS_JSONSCHEMA = True
except ImportError:
    Draft202012Validator = None
    SchemaError = Exception
    ValidationError = Exception
    _HAS_JSONSCHEMA = False

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_ENVELOPE_SCHEMA_REL = Path(
    "docs/contracts/android17-homologation-envelope-v0.1.schema.json"
)
DEFAULT_AOS_PACKAGE_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")

JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
CONTRACT_ID = "ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1"
PROTOCOL_ID = "ARKHE-ANDROID17-HOMOLOGATION-AND-DEVICE-QUALIFICATION-v0.1"
ENVELOPE_VERSION = "arkhe.android17.homologation.envelope.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.homologation.verifier_report.v0.1"

AOS_READ_ONLY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json"
)
AOS_READ_ONLY_SCHEMA_PATH = "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json"
AOS_READ_ONLY_OWNER_LOOP_ID = "dHi93Ie89Sc"
AOS_READ_ONLY_ACCESS_MODE = "READ_ONLY"
AOS_READ_ONLY_MUTATION_POLICY = "READ_ONLY_NO_MUTATION"
AOS_READ_ONLY_TARGET_PACKAGE_ID = "AOS-HOMOLOGATION-PACKAGE"
AOS_READ_ONLY_TARGET_ENVELOPE_KIND = "HOMOLOGATION-REPORT"

AACA_TARGET_SYSTEM = "AACA"
AACA_TARGET_LOOP_ID = "u9d5cRrs1Gw"
EVALUATION_SEPARATION_RULE = "SELF_EVALUATION != INDEPENDENT_VALIDATION"

REQUIRED_DOMAINS: tuple[str, ...] = tuple(f"DOM-{i:02d}" for i in range(1, 17))
REQUIRED_EVIDENCE_IDS: tuple[str, ...] = tuple(f"EV-{i:02d}" for i in range(1, 19))
VALID_VERIFICATION_STATES: tuple[str, ...] = (
    "NOT_RUN",
    "COLLECTED",
    "VERIFIED_WITHIN_SCOPE",
    "INDETERMINATE",
)
VALID_VERIFICATION_STATES_SET: frozenset[str] = frozenset(VALID_VERIFICATION_STATES)
REQUIRED_DOMAINS_SET: frozenset[str] = frozenset(REQUIRED_DOMAINS)
REQUIRED_EVIDENCE_IDS_SET: frozenset[str] = frozenset(REQUIRED_EVIDENCE_IDS)

FORBIDDEN_DEVICE_SOC_NAMES: tuple[str, ...] = (
    "Pixel",
    "Tensor",
    "Snapdragon",
    "MediaTek",
    "GM45K",
    "grizzly",
    "malibu",
)
FORBIDDEN_DEVICE_SOC_PATTERNS: tuple[tuple[str, re.Pattern[str]], ...] = tuple(
    (name, re.compile(rf"\b{re.escape(name)}\b", re.IGNORECASE))
    for name in FORBIDDEN_DEVICE_SOC_NAMES
)

SHA256_HEX_RE = re.compile(r"\A[0-9a-f]{64}\Z", re.ASCII)
ZERO_SHA256 = "0" * 64
VALID_SHA256_SAMPLE = "a3f5c8e1d9b204765123456789abcdef0123456789abcdef0123456789abcdef"

ROOT_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "envelope_version",
        "protocol_id",
        "aos_homologation_package_ref",
        "epistemic_locks",
        "target_tuple",
        "manifest_lock",
        "gki_kmi_profile",
        "recovery_preservation",
        "domains",
        "evidence_manifest",
        "aaca_handoff",
    }
)
AOS_REF_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "schema_id",
        "schema_path",
        "owner_loop_id",
        "access_mode",
        "mutation_policy",
        "target_package_id",
        "target_envelope_kind",
    }
)
EPISTEMIC_LOCKS_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "device_target",
        "homologation",
        "gki_modification",
        "freeze",
    }
)
TARGET_TUPLE_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "selection_state",
        "physical_collection_attested",
        "device_class_id",
        "hardware_revision_id",
        "variant_id",
        "firmware_build_id",
        "bootloader_version",
        "avb_key_fingerprint",
    }
)
MANIFEST_LOCK_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "manifest_file",
        "manifest_sha256",
        "blocker_ref",
    }
)
GKI_KMI_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "gki_version",
        "kmi_symbol_list_sha256",
        "gki_unmodified",
        "blocker_ref",
    }
)
RECOVERY_PRESERVATION_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "invariant_ref",
        "blocker_ref",
        "kill_switch_p2_verified",
        "system_ext_failure_recovery_verified",
    }
)
DOMAIN_ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "domain_id",
        "status",
        "evidence_refs",
        "evidence_sha256",
        "independent_aaca_verified",
    }
)
EVIDENCE_ENTRY_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "evidence_id",
        "status",
        "linked_domains",
        "artifact_sha256",
    }
)
AACA_HANDOFF_REQUIRED_KEYS: frozenset[str] = frozenset(
    {
        "target_system",
        "target_loop_id",
        "invariant_ref",
        "blocker_ref",
        "independent_evaluator_required",
        "self_certification_forbidden",
        "self_evaluation_equals_independent_validation",
        "evaluation_separation_rule",
        "verdict_status",
        "aaca_verdict_sha256",
    }
)

EXPECTED_AOS_REF_VALUES: dict[str, str] = {
    "schema_id": AOS_READ_ONLY_SCHEMA_ID,
    "schema_path": AOS_READ_ONLY_SCHEMA_PATH,
    "owner_loop_id": AOS_READ_ONLY_OWNER_LOOP_ID,
    "access_mode": AOS_READ_ONLY_ACCESS_MODE,
    "mutation_policy": AOS_READ_ONLY_MUTATION_POLICY,
    "target_package_id": AOS_READ_ONLY_TARGET_PACKAGE_ID,
    "target_envelope_kind": AOS_READ_ONLY_TARGET_ENVELOPE_KIND,
}

EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "device_target": "DEVICE_TARGET_NOT_SELECTED",
    "homologation": "HOMOLOGATION_NOT_ESTABLISHED",
    "gki_modification": "GKI_MODIFICATION_NOT_AUTHORIZED",
    "freeze": "FREEZE_NOT_AUTHORIZED",
}

# Catálogo fechado de códigos de erro fail-closed (`AND_HOM_*`).
AND_HOM_SCHEMA_ERROR = "AND_HOM_SCHEMA_ERROR"
AND_HOM_AOS_REF_MISMATCH = "AND_HOM_AOS_REF_MISMATCH"
AND_HOM_EPISTEMIC_LOCK_VIOLATION = "AND_HOM_EPISTEMIC_LOCK_VIOLATION"
AND_HOM_SELF_EVALUATION_DETECTED = "AND_HOM_SELF_EVALUATION_DETECTED"
AND_HOM_DOMAIN_COVERAGE_INVALID = "AND_HOM_DOMAIN_COVERAGE_INVALID"
AND_HOM_EVIDENCE_MANIFEST_INVALID = "AND_HOM_EVIDENCE_MANIFEST_INVALID"
AND_HOM_DIGEST_INVALID = "AND_HOM_DIGEST_INVALID"
AND_HOM_UNKNOWN_FIELD = "AND_HOM_UNKNOWN_FIELD"
AND_HOM_FORBIDDEN_HARDWARE_NAME = "AND_HOM_FORBIDDEN_HARDWARE_NAME"
AND_HOM_CLI_USAGE_ERROR = "AND_HOM_CLI_USAGE_ERROR"
AND_HOM_IO_ERROR = "AND_HOM_IO_ERROR"
AND_HOM_SELF_TEST_FAILED = "AND_HOM_SELF_TEST_FAILED"

CLOSED_ERROR_CODES: frozenset[str] = frozenset(
    {
        AND_HOM_SCHEMA_ERROR,
        AND_HOM_AOS_REF_MISMATCH,
        AND_HOM_EPISTEMIC_LOCK_VIOLATION,
        AND_HOM_SELF_EVALUATION_DETECTED,
        AND_HOM_DOMAIN_COVERAGE_INVALID,
        AND_HOM_EVIDENCE_MANIFEST_INVALID,
        AND_HOM_DIGEST_INVALID,
        AND_HOM_UNKNOWN_FIELD,
        AND_HOM_FORBIDDEN_HARDWARE_NAME,
        AND_HOM_CLI_USAGE_ERROR,
        AND_HOM_IO_ERROR,
        AND_HOM_SELF_TEST_FAILED,
    }
)


class HomologationEnvelopeVerifierError(ValueError):
    """Erro fail-closed com código fechado `AND_HOM_*`."""

    def __init__(self, code: str, message: str) -> None:
        normalized_code = code if code in CLOSED_ERROR_CODES else AND_HOM_SCHEMA_ERROR
        super().__init__(f"{normalized_code}: {message}")
        self.code = normalized_code
        self.message = message


@dataclass(frozen=True)
class EnvelopeViolation:
    """Violação fail-closed determinística emitida pelo verificador."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "path": self.path,
            "message": self.message,
        }


@dataclass(frozen=True)
class SelfTestVectorResult:
    """Resultado individual de um vetor positivo ou negativo no modo `--self-test`."""

    name: str
    expected_valid: bool
    passed: bool
    expected_codes: tuple[str, ...]
    observed_codes: tuple[str, ...]
    details: str

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "expected_valid": self.expected_valid,
            "passed": self.passed,
            "expected_codes": list(self.expected_codes),
            "observed_codes": list(self.observed_codes),
            "details": self.details,
        }


@dataclass(frozen=True)
class EnvelopeVerificationResult:
    """Resultado JSON determinístico emitido pelo verificador do envelope Android 17."""

    mode: str
    passed: bool
    status: str
    contract_id: str
    envelope_version: str
    protocol_id: str
    envelope_schema_path: str
    envelope_schema_sha256: str
    aos_package_schema_path: str
    aos_package_schema_sha256: str
    aos_reference_policy: str
    jsonschema_draft202012_active: bool
    python_optimize: bool
    violations: tuple[EnvelopeViolation, ...]
    self_test_vectors: tuple[SelfTestVectorResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "aos_package_schema_path": self.aos_package_schema_path,
            "aos_package_schema_sha256": self.aos_package_schema_sha256,
            "aos_reference_policy": self.aos_reference_policy,
            "contract_id": self.contract_id,
            "envelope_schema_path": self.envelope_schema_path,
            "envelope_schema_sha256": self.envelope_schema_sha256,
            "envelope_version": self.envelope_version,
            "evaluation_separation_rule": EVALUATION_SEPARATION_RULE,
            "jsonschema_draft202012_active": self.jsonschema_draft202012_active,
            "mode": self.mode,
            "passed": self.passed,
            "protocol_id": self.protocol_id,
            "python_optimize": self.python_optimize,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.self_test_vectors:
            negative_count = sum(1 for vec in self.self_test_vectors if not vec.expected_valid)
            positive_count = sum(1 for vec in self.self_test_vectors if vec.expected_valid)
            payload["self_test_summary"] = {
                "negative_vectors": negative_count,
                "passed_vectors": sum(1 for vec in self.self_test_vectors if vec.passed),
                "positive_vectors": positive_count,
                "total_vectors": len(self.self_test_vectors),
                "vectors": [vec.to_dict() for vec in self.self_test_vectors],
            }
        return payload


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_sha256_hex(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_HEX_RE.fullmatch(value)) and value != ZERO_SHA256


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito conforme AACA/F0.1 via helper SSOT `scripts/_strict_json_f01.py`."""
    try:
        return loads_strict_json_f01(raw)
    except StrictJsonF01Error as exc:
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            exc.message,
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise HomologationEnvelopeVerifierError(
            AND_HOM_IO_ERROR,
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def _is_inside_conditional_branch(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else", "contains"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[EnvelopeViolation],
) -> None:
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and not (
            _is_inside_conditional_branch(pointer)
        ):
            if node.get("additionalProperties") is not False:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_SCHEMA_ERROR,
                        pointer or "/",
                        "nó de objeto no schema sem additionalProperties=false",
                    )
                )
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            _check_all_object_nodes_closed(value, f"{pointer}/{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", violations)


def validate_aos_package_schema_readonly(aos_schema: dict[str, Any]) -> list[EnvelopeViolation]:
    """Audita em modo estritamente somente leitura o schema AOS-HOMOLOGATION-PACKAGE-v0.1."""
    violations: list[EnvelopeViolation] = []

    if aos_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            EnvelopeViolation(
                AND_HOM_AOS_REF_MISMATCH,
                "aos_schema/$schema",
                f"schema AOS somente leitura deve declarar {JSON_SCHEMA_DRAFT_2020_12!r}",
            )
        )

    if aos_schema.get("$id") != AOS_READ_ONLY_SCHEMA_ID:
        violations.append(
            EnvelopeViolation(
                AND_HOM_AOS_REF_MISMATCH,
                "aos_schema/$id",
                f"$id de AOS-HOMOLOGATION-PACKAGE divergente: esperado {AOS_READ_ONLY_SCHEMA_ID!r}, "
                f"obtido {aos_schema.get('$id')!r}",
            )
        )

    meta = aos_schema.get("x-aos-contract")
    if not isinstance(meta, Mapping) or meta.get("package_id") != AOS_READ_ONLY_TARGET_PACKAGE_ID:
        violations.append(
            EnvelopeViolation(
                AND_HOM_AOS_REF_MISMATCH,
                "aos_schema/x-aos-contract/package_id",
                f"package_id de AOS-HOMOLOGATION-PACKAGE deve ser {AOS_READ_ONLY_TARGET_PACKAGE_ID!r}",
            )
        )

    props = aos_schema.get("properties")
    envelope_kind_node = props.get("envelope_kind") if isinstance(props, Mapping) else None
    if (
        not isinstance(envelope_kind_node, Mapping)
        or envelope_kind_node.get("const") != AOS_READ_ONLY_TARGET_ENVELOPE_KIND
    ):
        violations.append(
            EnvelopeViolation(
                AND_HOM_AOS_REF_MISMATCH,
                "aos_schema/properties/envelope_kind",
                "envelope_kind de AOS-HOMOLOGATION-PACKAGE deve ser "
                f"{AOS_READ_ONLY_TARGET_ENVELOPE_KIND!r}",
            )
        )

    if _HAS_JSONSCHEMA and Draft202012Validator is not None:
        try:
            Draft202012Validator.check_schema(aos_schema)
        except SchemaError as exc:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_AOS_REF_MISMATCH,
                    "aos_schema",
                    f"schema AOS somente leitura inválido em Draft 2020-12: {exc}",
                )
            )

    return violations


def validate_envelope_schema_contract(
    envelope_schema: dict[str, Any],
    aos_schema: dict[str, Any],
) -> list[EnvelopeViolation]:
    """Valida fechamento Draft 2020-12 do schema do envelope e seu vínculo read-only com AOS."""
    violations: list[EnvelopeViolation] = []

    if envelope_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                "/$schema",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {envelope_schema.get('$schema')!r}",
            )
        )

    if _HAS_JSONSCHEMA and Draft202012Validator is not None:
        try:
            Draft202012Validator.check_schema(envelope_schema)
        except SchemaError as exc:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/",
                    f"schema Draft 2020-12 inválido: {exc}",
                )
            )

    _check_all_object_nodes_closed(envelope_schema, "", violations)

    defs = envelope_schema.get("$defs")
    if not isinstance(defs, Mapping):
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                "/$defs",
                "seção $defs ausente ou inválida no schema do envelope",
            )
        )
        return violations

    domain_enum = (
        defs.get("DomainId", {}).get("enum") if isinstance(defs.get("DomainId"), Mapping) else None
    )
    if not isinstance(domain_enum, list) or tuple(domain_enum) != REQUIRED_DOMAINS:
        violations.append(
            EnvelopeViolation(
                AND_HOM_DOMAIN_COVERAGE_INVALID,
                "/$defs/DomainId/enum",
                "enum DomainId no schema deve conter exatamente DOM-01..DOM-16",
            )
        )

    ev_enum = (
        defs.get("EvidenceId", {}).get("enum")
        if isinstance(defs.get("EvidenceId"), Mapping)
        else None
    )
    if not isinstance(ev_enum, list) or tuple(ev_enum) != REQUIRED_EVIDENCE_IDS:
        violations.append(
            EnvelopeViolation(
                AND_HOM_EVIDENCE_MANIFEST_INVALID,
                "/$defs/EvidenceId/enum",
                "enum EvidenceId no schema deve conter exatamente EV-01..EV-18",
            )
        )

    state_enum = (
        defs.get("VerificationState", {}).get("enum")
        if isinstance(defs.get("VerificationState"), Mapping)
        else None
    )
    if not isinstance(state_enum, list) or tuple(state_enum) != VALID_VERIFICATION_STATES:
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                "/$defs/VerificationState/enum",
                f"enum VerificationState divergente: esperado {list(VALID_VERIFICATION_STATES)!r}",
            )
        )

    aos_ref_def = defs.get("AosHomologationPackageReadOnlyRef")
    aos_ref_props = aos_ref_def.get("properties") if isinstance(aos_ref_def, Mapping) else None
    if not isinstance(aos_ref_props, Mapping):
        violations.append(
            EnvelopeViolation(
                AND_HOM_AOS_REF_MISMATCH,
                "/$defs/AosHomologationPackageReadOnlyRef",
                "definição AosHomologationPackageReadOnlyRef ausente no schema do envelope",
            )
        )
    else:
        expected_consts = dict(EXPECTED_AOS_REF_VALUES)
        if isinstance(aos_schema.get("$id"), str):
            expected_consts["schema_id"] = aos_schema["$id"]
        for field, expected_const in expected_consts.items():
            prop_node = aos_ref_props.get(field)
            observed_const = prop_node.get("const") if isinstance(prop_node, Mapping) else None
            if observed_const != expected_const:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_AOS_REF_MISMATCH,
                        f"/$defs/AosHomologationPackageReadOnlyRef/properties/{field}",
                        f"constante de referência AOS somente leitura divergente: "
                        f"esperado {expected_const!r}, obtido {observed_const!r}",
                    )
                )

    return violations


def _classify_schema_error(error: Any) -> str:
    path_parts = [str(part) for part in error.absolute_path]
    validator_name = getattr(error, "validator", "")

    if validator_name == "additionalProperties":
        return AND_HOM_UNKNOWN_FIELD
    if "aos_homologation_package_ref" in path_parts:
        return AND_HOM_AOS_REF_MISMATCH
    if "epistemic_locks" in path_parts or (
        "target_tuple" in path_parts
        and any(p in {"selection_state", "physical_collection_attested"} for p in path_parts)
    ):
        return AND_HOM_EPISTEMIC_LOCK_VIOLATION
    if "aaca_handoff" in path_parts:
        if "aaca_verdict_sha256" in path_parts:
            return AND_HOM_DIGEST_INVALID
        return AND_HOM_SELF_EVALUATION_DETECTED
    if any(
        part
        in {
            "evidence_sha256",
            "artifact_sha256",
            "manifest_sha256",
            "kmi_symbol_list_sha256",
            "avb_key_fingerprint",
        }
        for part in path_parts
    ):
        return AND_HOM_DIGEST_INVALID
    if "domains" in path_parts:
        if "independent_aaca_verified" in path_parts:
            return AND_HOM_SELF_EVALUATION_DETECTED
        return AND_HOM_DOMAIN_COVERAGE_INVALID
    if "evidence_manifest" in path_parts:
        return AND_HOM_EVIDENCE_MANIFEST_INVALID
    return AND_HOM_SCHEMA_ERROR


def _check_closed_object_keys(
    obj: Any,
    *,
    path: str,
    required_keys: frozenset[str],
    violations: list[EnvelopeViolation],
) -> Mapping[str, Any] | None:
    if not isinstance(obj, Mapping):
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                path,
                "deve ser um objeto JSON",
            )
        )
        return None

    keys = set(obj.keys())
    missing = sorted(required_keys - keys)
    extra = sorted(keys - required_keys)
    for key in missing:
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                f"{path}/{key}" if path != "/" else f"/{key}",
                f"campo obrigatório ausente: {key}",
            )
        )
    for key in extra:
        violations.append(
            EnvelopeViolation(
                AND_HOM_UNKNOWN_FIELD,
                f"{path}/{key}" if path != "/" else f"/{key}",
                f"chave extra fora do schema fechado (additionalProperties: false): {key}",
            )
        )
    return obj


def _check_self_evaluation_identity_pair(
    mapping: Mapping[str, Any],
    *,
    path: str,
    violations: list[EnvelopeViolation],
) -> None:
    identity_pairs = (
        ("evaluator_id", "subject_id"),
        ("verifier_identity", "executor_identity"),
    )
    for eval_key, subj_key in identity_pairs:
        if eval_key in mapping and subj_key in mapping:
            eval_val = mapping.get(eval_key)
            subj_val = mapping.get(subj_key)
            if _is_non_empty_str(eval_val) and _is_non_empty_str(subj_val):
                if eval_val.strip().casefold() == subj_val.strip().casefold():
                    violations.append(
                        EnvelopeViolation(
                            AND_HOM_SELF_EVALUATION_DETECTED,
                            path,
                            f"autoavaliação proibida ({EVALUATION_SEPARATION_RULE}): "
                            f"{eval_key} == {subj_key} ({eval_val!r})",
                        )
                    )


def _scan_forbidden_hardware_names(
    node: Any,
    path: str,
    violations: list[EnvelopeViolation],
) -> None:
    if isinstance(node, str):
        for label, pattern in FORBIDDEN_DEVICE_SOC_PATTERNS:
            if pattern.search(node):
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_FORBIDDEN_HARDWARE_NAME,
                        path,
                        f"nome comercial/SoC proibido detectado no envelope agnóstico: {label}",
                    )
                )
    elif isinstance(node, Mapping):
        for key, value in node.items():
            child_path = f"{path}/{key}" if path != "/" else f"/{key}"
            _scan_forbidden_hardware_names(value, child_path, violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _scan_forbidden_hardware_names(item, f"{path}/{idx}", violations)


def _validate_nullable_non_empty_str(
    value: Any,
    *,
    path: str,
    violations: list[EnvelopeViolation],
) -> None:
    if value is not None and not _is_non_empty_str(value):
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                path,
                "deve ser null ou string não vazia",
            )
        )


def _validate_nullable_sha256(
    value: Any,
    *,
    path: str,
    required_non_null: bool,
    violations: list[EnvelopeViolation],
) -> None:
    if value is None:
        if required_non_null:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_DIGEST_INVALID,
                    path,
                    "digest SHA-256 obrigatório não pode ser null neste estado",
                )
            )
        return
    if not _is_valid_sha256_hex(value):
        violations.append(
            EnvelopeViolation(
                AND_HOM_DIGEST_INVALID,
                path,
                "digest SHA-256 deve ter 64 dígitos hexadecimais minúsculos e não pode ser zerado",
            )
        )


def _validate_envelope_semantics_stdlib(
    payload: Any,
    aos_schema: dict[str, Any],
    violations: list[EnvelopeViolation],
) -> None:
    root = _check_closed_object_keys(
        payload,
        path="/",
        required_keys=ROOT_REQUIRED_KEYS,
        violations=violations,
    )
    if root is None:
        return

    _check_self_evaluation_identity_pair(root, path="/", violations=violations)
    _scan_forbidden_hardware_names(root, "/", violations)

    if root.get("envelope_version") != ENVELOPE_VERSION:
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                "/envelope_version",
                f"envelope_version deve ser {ENVELOPE_VERSION!r}, obtido {root.get('envelope_version')!r}",
            )
        )

    if root.get("protocol_id") != PROTOCOL_ID:
        violations.append(
            EnvelopeViolation(
                AND_HOM_SCHEMA_ERROR,
                "/protocol_id",
                f"protocol_id deve ser {PROTOCOL_ID!r}, obtido {root.get('protocol_id')!r}",
            )
        )

    # 1. Referência estritamente somente leitura ao contrato AOS-HOMOLOGATION-PACKAGE-v0.1.
    aos_ref = _check_closed_object_keys(
        root.get("aos_homologation_package_ref"),
        path="/aos_homologation_package_ref",
        required_keys=AOS_REF_REQUIRED_KEYS,
        violations=violations,
    )
    if aos_ref is not None:
        expected_aos_ref = dict(EXPECTED_AOS_REF_VALUES)
        if isinstance(aos_schema.get("$id"), str):
            expected_aos_ref["schema_id"] = aos_schema["$id"]
        for field, expected_val in expected_aos_ref.items():
            if aos_ref.get(field) != expected_val:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_AOS_REF_MISMATCH,
                        f"/aos_homologation_package_ref/{field}",
                        f"esperado {expected_val!r}, obtido {aos_ref.get(field)!r}",
                    )
                )

    # 2. Travas epistêmicas imutáveis fail-closed.
    locks = _check_closed_object_keys(
        root.get("epistemic_locks"),
        path="/epistemic_locks",
        required_keys=EPISTEMIC_LOCKS_REQUIRED_KEYS,
        violations=violations,
    )
    if locks is not None:
        for field, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
            if locks.get(field) != expected_val:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EPISTEMIC_LOCK_VIOLATION,
                        f"/epistemic_locks/{field}",
                        f"trava epistêmica violada: esperado {expected_val!r}, obtido {locks.get(field)!r}",
                    )
                )

    # 3. Tupla de alvo agnóstica de hardware.
    target_tuple = _check_closed_object_keys(
        root.get("target_tuple"),
        path="/target_tuple",
        required_keys=TARGET_TUPLE_REQUIRED_KEYS,
        violations=violations,
    )
    if target_tuple is not None:
        if target_tuple.get("selection_state") != "DEVICE_TARGET_NOT_SELECTED":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_EPISTEMIC_LOCK_VIOLATION,
                    "/target_tuple/selection_state",
                    "selection_state deve permanecer 'DEVICE_TARGET_NOT_SELECTED'",
                )
            )
        if target_tuple.get("physical_collection_attested") is not False:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_EPISTEMIC_LOCK_VIOLATION,
                    "/target_tuple/physical_collection_attested",
                    "physical_collection_attested deve permanecer false sob DEVICE_TARGET_NOT_SELECTED",
                )
            )
        for field in (
            "device_class_id",
            "hardware_revision_id",
            "variant_id",
            "firmware_build_id",
            "bootloader_version",
        ):
            _validate_nullable_non_empty_str(
                target_tuple.get(field),
                path=f"/target_tuple/{field}",
                violations=violations,
            )
        _validate_nullable_sha256(
            target_tuple.get("avb_key_fingerprint"),
            path="/target_tuple/avb_key_fingerprint",
            required_non_null=False,
            violations=violations,
        )

    # 4. Manifesto travado (AND-B04).
    manifest_lock = _check_closed_object_keys(
        root.get("manifest_lock"),
        path="/manifest_lock",
        required_keys=MANIFEST_LOCK_REQUIRED_KEYS,
        violations=violations,
    )
    if manifest_lock is not None:
        if manifest_lock.get("manifest_file") != "android17-qpr2-locked.xml":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/manifest_lock/manifest_file",
                    "manifest_file deve ser 'android17-qpr2-locked.xml'",
                )
            )
        if manifest_lock.get("blocker_ref") != "AND-B04":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/manifest_lock/blocker_ref",
                    "blocker_ref deve ser 'AND-B04'",
                )
            )
        _validate_nullable_sha256(
            manifest_lock.get("manifest_sha256"),
            path="/manifest_lock/manifest_sha256",
            required_non_null=False,
            violations=violations,
        )

    # 5. Perfil GKI/KMI (AND-B06).
    gki_profile = _check_closed_object_keys(
        root.get("gki_kmi_profile"),
        path="/gki_kmi_profile",
        required_keys=GKI_KMI_REQUIRED_KEYS,
        violations=violations,
    )
    if gki_profile is not None:
        _validate_nullable_non_empty_str(
            gki_profile.get("gki_version"),
            path="/gki_kmi_profile/gki_version",
            violations=violations,
        )
        _validate_nullable_sha256(
            gki_profile.get("kmi_symbol_list_sha256"),
            path="/gki_kmi_profile/kmi_symbol_list_sha256",
            required_non_null=False,
            violations=violations,
        )
        if gki_profile.get("gki_unmodified") is not True:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_EPISTEMIC_LOCK_VIOLATION,
                    "/gki_kmi_profile/gki_unmodified",
                    "gki_unmodified deve permanecer true (GKI_MODIFICATION_NOT_AUTHORIZED)",
                )
            )
        if gki_profile.get("blocker_ref") != "AND-B06":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/gki_kmi_profile/blocker_ref",
                    "blocker_ref deve ser 'AND-B06'",
                )
            )

    # 6. Preservação de recuperação nativa (AND-I07, AND-B15).
    recovery = _check_closed_object_keys(
        root.get("recovery_preservation"),
        path="/recovery_preservation",
        required_keys=RECOVERY_PRESERVATION_REQUIRED_KEYS,
        violations=violations,
    )
    if recovery is not None:
        if recovery.get("invariant_ref") != "AND-I07":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/recovery_preservation/invariant_ref",
                    "invariant_ref deve ser 'AND-I07'",
                )
            )
        if recovery.get("blocker_ref") != "AND-B15":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/recovery_preservation/blocker_ref",
                    "blocker_ref deve ser 'AND-B15'",
                )
            )
        for bool_field in ("kill_switch_p2_verified", "system_ext_failure_recovery_verified"):
            if not isinstance(recovery.get(bool_field), bool):
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_SCHEMA_ERROR,
                        f"/recovery_preservation/{bool_field}",
                        f"{bool_field} deve ser booleano",
                    )
                )

    # 7. Cobertura completa e fechada dos 16 domínios (`DOM-01..DOM-16`).
    domains_raw = root.get("domains")
    if not isinstance(domains_raw, list):
        violations.append(
            EnvelopeViolation(
                AND_HOM_DOMAIN_COVERAGE_INVALID,
                "/domains",
                "domains deve ser uma lista com exatamente 16 domínios (DOM-01..DOM-16)",
            )
        )
    else:
        if len(domains_raw) != len(REQUIRED_DOMAINS):
            violations.append(
                EnvelopeViolation(
                    AND_HOM_DOMAIN_COVERAGE_INVALID,
                    "/domains",
                    f"esperados exatamente {len(REQUIRED_DOMAINS)} domínios, encontrados {len(domains_raw)}",
                )
            )
        seen_domains: set[str] = set()
        for idx, entry in enumerate(domains_raw):
            entry_path = f"/domains/{idx}"
            dom_obj = _check_closed_object_keys(
                entry,
                path=entry_path,
                required_keys=DOMAIN_ENTRY_REQUIRED_KEYS,
                violations=violations,
            )
            if dom_obj is None:
                continue
            dom_id = dom_obj.get("domain_id")
            if not isinstance(dom_id, str) or dom_id not in REQUIRED_DOMAINS_SET:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_DOMAIN_COVERAGE_INVALID,
                        f"{entry_path}/domain_id",
                        f"domain_id inválido fora de DOM-01..DOM-16: {dom_id!r}",
                    )
                )
            elif dom_id in seen_domains:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_DOMAIN_COVERAGE_INVALID,
                        f"{entry_path}/domain_id",
                        f"domínio duplicado em domains: {dom_id}",
                    )
                )
            else:
                seen_domains.add(dom_id)

            status = dom_obj.get("status")
            if not isinstance(status, str) or status not in VALID_VERIFICATION_STATES_SET:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_DOMAIN_COVERAGE_INVALID,
                        f"{entry_path}/status",
                        f"status de domínio inválido: {status!r}",
                    )
                )

            ev_refs = dom_obj.get("evidence_refs")
            if not isinstance(ev_refs, list) or not ev_refs:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EVIDENCE_MANIFEST_INVALID,
                        f"{entry_path}/evidence_refs",
                        "evidence_refs deve ser lista não vazia de IDs EV-01..EV-18",
                    )
                )
            else:
                seen_refs: set[str] = set()
                for ref_idx, ev_ref in enumerate(ev_refs):
                    if not isinstance(ev_ref, str) or ev_ref not in REQUIRED_EVIDENCE_IDS_SET:
                        violations.append(
                            EnvelopeViolation(
                                AND_HOM_EVIDENCE_MANIFEST_INVALID,
                                f"{entry_path}/evidence_refs/{ref_idx}",
                                f"referência de evidência inválida fora de EV-01..EV-18: {ev_ref!r}",
                            )
                        )
                    elif ev_ref in seen_refs:
                        violations.append(
                            EnvelopeViolation(
                                AND_HOM_EVIDENCE_MANIFEST_INVALID,
                                f"{entry_path}/evidence_refs/{ref_idx}",
                                f"referência de evidência duplicada: {ev_ref}",
                            )
                        )
                    else:
                        seen_refs.add(ev_ref)

            needs_digest = status in {"COLLECTED", "VERIFIED_WITHIN_SCOPE"}
            _validate_nullable_sha256(
                dom_obj.get("evidence_sha256"),
                path=f"{entry_path}/evidence_sha256",
                required_non_null=needs_digest,
                violations=violations,
            )

            indep_verified = dom_obj.get("independent_aaca_verified")
            if not isinstance(indep_verified, bool):
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_SELF_EVALUATION_DETECTED,
                        f"{entry_path}/independent_aaca_verified",
                        "independent_aaca_verified deve ser booleano",
                    )
                )
            elif status == "VERIFIED_WITHIN_SCOPE" and indep_verified is not True:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_SELF_EVALUATION_DETECTED,
                        f"{entry_path}/independent_aaca_verified",
                        f"domínio {dom_id!r} em VERIFIED_WITHIN_SCOPE exige "
                        "independent_aaca_verified=true (AACA u9d5cRrs1Gw)",
                    )
                )

        for req_dom in REQUIRED_DOMAINS:
            if req_dom not in seen_domains:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_DOMAIN_COVERAGE_INVALID,
                        "/domains",
                        f"domínio obrigatório ausente em DOM-01..DOM-16: {req_dom}",
                    )
                )

    # 8. Cobertura completa e fechada das 18 evidências (`EV-01..EV-18`).
    evidence_raw = root.get("evidence_manifest")
    if not isinstance(evidence_raw, list):
        violations.append(
            EnvelopeViolation(
                AND_HOM_EVIDENCE_MANIFEST_INVALID,
                "/evidence_manifest",
                "evidence_manifest deve ser lista com exatamente 18 classes (EV-01..EV-18)",
            )
        )
    else:
        if len(evidence_raw) != len(REQUIRED_EVIDENCE_IDS):
            violations.append(
                EnvelopeViolation(
                    AND_HOM_EVIDENCE_MANIFEST_INVALID,
                    "/evidence_manifest",
                    f"esperadas exatamente {len(REQUIRED_EVIDENCE_IDS)} classes de evidência, "
                    f"encontradas {len(evidence_raw)}",
                )
            )
        seen_evidence: set[str] = set()
        for idx, entry in enumerate(evidence_raw):
            entry_path = f"/evidence_manifest/{idx}"
            ev_obj = _check_closed_object_keys(
                entry,
                path=entry_path,
                required_keys=EVIDENCE_ENTRY_REQUIRED_KEYS,
                violations=violations,
            )
            if ev_obj is None:
                continue
            ev_id = ev_obj.get("evidence_id")
            if not isinstance(ev_id, str) or ev_id not in REQUIRED_EVIDENCE_IDS_SET:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EVIDENCE_MANIFEST_INVALID,
                        f"{entry_path}/evidence_id",
                        f"evidence_id inválido fora de EV-01..EV-18: {ev_id!r}",
                    )
                )
            elif ev_id in seen_evidence:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EVIDENCE_MANIFEST_INVALID,
                        f"{entry_path}/evidence_id",
                        f"evidência duplicada em evidence_manifest: {ev_id}",
                    )
                )
            else:
                seen_evidence.add(ev_id)

            ev_status = ev_obj.get("status")
            if not isinstance(ev_status, str) or ev_status not in VALID_VERIFICATION_STATES_SET:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EVIDENCE_MANIFEST_INVALID,
                        f"{entry_path}/status",
                        f"status de evidência inválido: {ev_status!r}",
                    )
                )

            linked = ev_obj.get("linked_domains")
            if not isinstance(linked, list) or not linked:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_DOMAIN_COVERAGE_INVALID,
                        f"{entry_path}/linked_domains",
                        "linked_domains deve ser lista não vazia de DOM-01..DOM-16",
                    )
                )
            else:
                seen_linked: set[str] = set()
                for link_idx, dom_ref in enumerate(linked):
                    if not isinstance(dom_ref, str) or dom_ref not in REQUIRED_DOMAINS_SET:
                        violations.append(
                            EnvelopeViolation(
                                AND_HOM_DOMAIN_COVERAGE_INVALID,
                                f"{entry_path}/linked_domains/{link_idx}",
                                f"linked_domain inválido fora de DOM-01..DOM-16: {dom_ref!r}",
                            )
                        )
                    elif dom_ref in seen_linked:
                        violations.append(
                            EnvelopeViolation(
                                AND_HOM_DOMAIN_COVERAGE_INVALID,
                                f"{entry_path}/linked_domains/{link_idx}",
                                f"linked_domain duplicado: {dom_ref}",
                            )
                        )
                    else:
                        seen_linked.add(dom_ref)

            needs_artifact = ev_status in {"COLLECTED", "VERIFIED_WITHIN_SCOPE"}
            _validate_nullable_sha256(
                ev_obj.get("artifact_sha256"),
                path=f"{entry_path}/artifact_sha256",
                required_non_null=needs_artifact,
                violations=violations,
            )

        for req_ev in REQUIRED_EVIDENCE_IDS:
            if req_ev not in seen_evidence:
                violations.append(
                    EnvelopeViolation(
                        AND_HOM_EVIDENCE_MANIFEST_INVALID,
                        "/evidence_manifest",
                        f"classe de evidência obrigatória ausente em EV-01..EV-18: {req_ev}",
                    )
                )

    # 9. Handoff independente AACA (AND-I12, AND-B16, SELF_EVALUATION != INDEPENDENT_VALIDATION).
    aaca = _check_closed_object_keys(
        root.get("aaca_handoff"),
        path="/aaca_handoff",
        required_keys=AACA_HANDOFF_REQUIRED_KEYS,
        violations=violations,
    )
    if aaca is not None:
        _check_self_evaluation_identity_pair(aaca, path="/aaca_handoff", violations=violations)

        if aaca.get("target_system") != AACA_TARGET_SYSTEM:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/target_system",
                    f"target_system deve ser {AACA_TARGET_SYSTEM!r}",
                )
            )
        if aaca.get("target_loop_id") != AACA_TARGET_LOOP_ID:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/target_loop_id",
                    f"target_loop_id deve ser {AACA_TARGET_LOOP_ID!r}",
                )
            )
        if aaca.get("invariant_ref") != "AND-I12":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/aaca_handoff/invariant_ref",
                    "invariant_ref deve ser 'AND-I12'",
                )
            )
        if aaca.get("blocker_ref") != "AND-B16":
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/aaca_handoff/blocker_ref",
                    "blocker_ref deve ser 'AND-B16'",
                )
            )
        if aaca.get("independent_evaluator_required") is not True:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/independent_evaluator_required",
                    "independent_evaluator_required deve ser true",
                )
            )
        if aaca.get("self_certification_forbidden") is not True:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/self_certification_forbidden",
                    "self_certification_forbidden deve ser true",
                )
            )
        if aaca.get("self_evaluation_equals_independent_validation") is not False:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/self_evaluation_equals_independent_validation",
                    "self_evaluation_equals_independent_validation deve ser false",
                )
            )
        if aaca.get("evaluation_separation_rule") != EVALUATION_SEPARATION_RULE:
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_EVALUATION_DETECTED,
                    "/aaca_handoff/evaluation_separation_rule",
                    f"evaluation_separation_rule deve preservar {EVALUATION_SEPARATION_RULE!r}",
                )
            )
        verdict_status = aaca.get("verdict_status")
        if (
            not isinstance(verdict_status, str)
            or verdict_status not in VALID_VERIFICATION_STATES_SET
        ):
            violations.append(
                EnvelopeViolation(
                    AND_HOM_SCHEMA_ERROR,
                    "/aaca_handoff/verdict_status",
                    f"verdict_status inválido: {verdict_status!r}",
                )
            )
        _validate_nullable_sha256(
            aaca.get("aaca_verdict_sha256"),
            path="/aaca_handoff/aaca_verdict_sha256",
            required_non_null=(verdict_status == "VERIFIED_WITHIN_SCOPE"),
            violations=violations,
        )


def _dedupe_and_sort_violations(
    violations: Sequence[EnvelopeViolation],
) -> tuple[EnvelopeViolation, ...]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[EnvelopeViolation] = []
    for item in violations:
        key = (item.code, item.path, item.message)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda item: (item.code, item.path, item.message))
    return tuple(unique)


def _resolve_schema_paths(
    *,
    schema_path: Path | None,
    aos_schema_path: Path | None,
    repo_root: Path | None,
) -> tuple[Path, Path]:
    effective_root = repo_root if repo_root is not None else REPO_ROOT_DEFAULT
    env_schema = (
        schema_path if schema_path is not None else (effective_root / DEFAULT_ENVELOPE_SCHEMA_REL)
    )
    aos_schema = (
        aos_schema_path
        if aos_schema_path is not None
        else (effective_root / DEFAULT_AOS_PACKAGE_SCHEMA_REL)
    )
    return env_schema, aos_schema


def _verify_payload_with_loaded_schemas(
    payload: Any,
    *,
    envelope_schema: dict[str, Any],
    envelope_schema_path: Path,
    envelope_schema_sha256: str,
    aos_schema: dict[str, Any],
    aos_schema_path: Path,
    aos_schema_sha256: str,
    base_schema_violations: Sequence[EnvelopeViolation],
) -> EnvelopeVerificationResult:
    violations: list[EnvelopeViolation] = list(base_schema_violations)

    if _HAS_JSONSCHEMA and Draft202012Validator is not None and not base_schema_violations:
        validator = Draft202012Validator(envelope_schema)
        schema_errors = sorted(
            validator.iter_errors(payload),
            key=lambda err: (
                "/".join(str(part) for part in err.absolute_path),
                err.validator,
                err.message,
            ),
        )
        for err in schema_errors:
            ptr = (
                "/" + "/".join(str(part) for part in err.absolute_path)
                if err.absolute_path
                else "/"
            )
            violations.append(
                EnvelopeViolation(
                    _classify_schema_error(err),
                    ptr,
                    f"schema Draft 2020-12: {err.message}",
                )
            )

    _validate_envelope_semantics_stdlib(payload, aos_schema, violations)

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return EnvelopeVerificationResult(
        mode="envelope",
        passed=passed,
        status="VERIFIED_ENVELOPE_IN_SCOPE" if passed else "REJECTED_FAIL_CLOSED",
        contract_id=CONTRACT_ID,
        envelope_version=ENVELOPE_VERSION,
        protocol_id=PROTOCOL_ID,
        envelope_schema_path=envelope_schema_path.as_posix(),
        envelope_schema_sha256=envelope_schema_sha256,
        aos_package_schema_path=aos_schema_path.as_posix(),
        aos_package_schema_sha256=aos_schema_sha256,
        aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
        jsonschema_draft202012_active=_HAS_JSONSCHEMA,
        python_optimize=not __debug__,
        violations=sorted_violations,
    )


def verify_envelope_payload(
    payload: Any,
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Valida em memória um payload de envelope Android 17 contra o schema e invariantes."""
    env_schema_path, aos_pkg_path = _resolve_schema_paths(
        schema_path=schema_path,
        aos_schema_path=aos_schema_path,
        repo_root=repo_root,
    )
    envelope_schema, envelope_schema_sha256 = load_strict_json_file(env_schema_path)
    aos_schema, aos_schema_sha256 = load_strict_json_file(aos_pkg_path)

    base_violations = [
        *validate_aos_package_schema_readonly(aos_schema),
        *validate_envelope_schema_contract(envelope_schema, aos_schema),
    ]
    return _verify_payload_with_loaded_schemas(
        payload,
        envelope_schema=envelope_schema,
        envelope_schema_path=env_schema_path,
        envelope_schema_sha256=envelope_schema_sha256,
        aos_schema=aos_schema,
        aos_schema_path=aos_pkg_path,
        aos_schema_sha256=aos_schema_sha256,
        base_schema_violations=base_violations,
    )


def verify_envelope_file(
    envelope_path: Path,
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Lê e valida um arquivo JSON de envelope Android 17 em modo fail-closed."""
    payload, _ = load_strict_json_file(envelope_path)
    return verify_envelope_payload(
        payload,
        schema_path=schema_path,
        aos_schema_path=aos_schema_path,
        repo_root=repo_root,
    )


def build_canonical_valid_envelope() -> dict[str, Any]:
    """Constrói um envelope candidato canônico válido com travas fail-closed intactas."""
    return {
        "envelope_version": ENVELOPE_VERSION,
        "protocol_id": PROTOCOL_ID,
        "aos_homologation_package_ref": dict(EXPECTED_AOS_REF_VALUES),
        "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
        "target_tuple": {
            "selection_state": "DEVICE_TARGET_NOT_SELECTED",
            "physical_collection_attested": False,
            "device_class_id": None,
            "hardware_revision_id": None,
            "variant_id": None,
            "firmware_build_id": None,
            "bootloader_version": None,
            "avb_key_fingerprint": None,
        },
        "manifest_lock": {
            "manifest_file": "android17-qpr2-locked.xml",
            "manifest_sha256": None,
            "blocker_ref": "AND-B04",
        },
        "gki_kmi_profile": {
            "gki_version": None,
            "kmi_symbol_list_sha256": None,
            "gki_unmodified": True,
            "blocker_ref": "AND-B06",
        },
        "recovery_preservation": {
            "invariant_ref": "AND-I07",
            "blocker_ref": "AND-B15",
            "kill_switch_p2_verified": False,
            "system_ext_failure_recovery_verified": False,
        },
        "domains": [
            {
                "domain_id": dom_id,
                "status": "NOT_RUN",
                "evidence_refs": [REQUIRED_EVIDENCE_IDS[idx]],
                "evidence_sha256": None,
                "independent_aaca_verified": False,
            }
            for idx, dom_id in enumerate(REQUIRED_DOMAINS)
        ],
        "evidence_manifest": [
            {
                "evidence_id": ev_id,
                "status": "NOT_RUN",
                "linked_domains": [REQUIRED_DOMAINS[idx % len(REQUIRED_DOMAINS)]],
                "artifact_sha256": None,
            }
            for idx, ev_id in enumerate(REQUIRED_EVIDENCE_IDS)
        ],
        "aaca_handoff": {
            "target_system": AACA_TARGET_SYSTEM,
            "target_loop_id": AACA_TARGET_LOOP_ID,
            "invariant_ref": "AND-I12",
            "blocker_ref": "AND-B16",
            "independent_evaluator_required": True,
            "self_certification_forbidden": True,
            "self_evaluation_equals_independent_validation": False,
            "evaluation_separation_rule": EVALUATION_SEPARATION_RULE,
            "verdict_status": "NOT_RUN",
            "aaca_verdict_sha256": None,
        },
    }


def _build_self_test_vectors() -> list[tuple[str, bool, tuple[str, ...], dict[str, Any]]]:
    base = build_canonical_valid_envelope()

    # Positivo 1: envelope canônico em NOT_RUN com todas as travas preservadas
    pos_draft = copy.deepcopy(base)

    # Positivo 2: evidência coletada com SHA-256 válido e DOM-01 verificado por AACA
    pos_collected = copy.deepcopy(base)
    pos_collected["domains"][0]["status"] = "VERIFIED_WITHIN_SCOPE"
    pos_collected["domains"][0]["evidence_sha256"] = VALID_SHA256_SAMPLE
    pos_collected["domains"][0]["independent_aaca_verified"] = True
    pos_collected["evidence_manifest"][0]["status"] = "COLLECTED"
    pos_collected["evidence_manifest"][0]["artifact_sha256"] = VALID_SHA256_SAMPLE

    # Negativo 1: promoção indevida para HOMOLOGATION_ESTABLISHED
    neg_homologation = copy.deepcopy(base)
    neg_homologation["epistemic_locks"]["homologation"] = "HOMOLOGATION_ESTABLISHED"

    # Negativo 2: promoção indevida para DEVICE_TARGET_SELECTED
    neg_device_selected = copy.deepcopy(base)
    neg_device_selected["epistemic_locks"]["device_target"] = "DEVICE_TARGET_SELECTED"
    neg_device_selected["target_tuple"]["selection_state"] = "DEVICE_TARGET_SELECTED"

    # Negativo 3: violação explícita da regra SELF_EVALUATION != INDEPENDENT_VALIDATION
    neg_self_eval_rule = copy.deepcopy(base)
    neg_self_eval_rule["aaca_handoff"]["evaluation_separation_rule"] = (
        "SELF_EVALUATION == INDEPENDENT_VALIDATION"
    )
    neg_self_eval_rule["aaca_handoff"]["self_evaluation_equals_independent_validation"] = True

    # Negativo 4: autoavaliação explícita evaluator_id == subject_id
    neg_evaluator_eq_subject = copy.deepcopy(base)
    neg_evaluator_eq_subject["aaca_handoff"]["evaluator_id"] = "team-android17-build"
    neg_evaluator_eq_subject["aaca_handoff"]["subject_id"] = "team-android17-build"

    # Negativo 5: omissão de domínio em DOM-01..16 (DOM-16 removido)
    neg_missing_dom16 = copy.deepcopy(base)
    neg_missing_dom16["domains"].pop()

    # Negativo 6: duplicata em DOM-01..16 substituindo DOM-16 por DOM-01
    neg_duplicate_dom01 = copy.deepcopy(base)
    neg_duplicate_dom01["domains"][-1]["domain_id"] = "DOM-01"

    # Negativo 7: classe de evidência inválida fora de EV-01..18
    neg_invalid_ev = copy.deepcopy(base)
    neg_invalid_ev["evidence_manifest"][0]["evidence_id"] = "EV-99"

    # Negativo 8: digest SHA-256 zerado em evidência coletada
    neg_zero_sha256 = copy.deepcopy(base)
    neg_zero_sha256["evidence_manifest"][0]["status"] = "COLLECTED"
    neg_zero_sha256["evidence_manifest"][0]["artifact_sha256"] = ZERO_SHA256

    # Negativo 9: chave extra desconhecida fora do schema fechado
    neg_extra_key = copy.deepcopy(base)
    neg_extra_key["undeclared_extra_key"] = "bypass"

    # Negativo 10: adulteração da referência somente leitura AOS-HOMOLOGATION-PACKAGE
    neg_aos_ref_tamper = copy.deepcopy(base)
    neg_aos_ref_tamper["aos_homologation_package_ref"]["mutation_policy"] = "READ_WRITE"

    # Negativo 11: domínio VERIFIED_WITHIN_SCOPE sem verificação independente AACA
    neg_domain_without_aaca = copy.deepcopy(base)
    neg_domain_without_aaca["domains"][0]["status"] = "VERIFIED_WITHIN_SCOPE"
    neg_domain_without_aaca["domains"][0]["evidence_sha256"] = VALID_SHA256_SAMPLE
    neg_domain_without_aaca["domains"][0]["independent_aaca_verified"] = False

    # Negativo 12: codinomes GM45K/grizzly/malibu no envelope agnóstico sob DEVICE_TARGET_NOT_SELECTED
    neg_gm45k_codenames = copy.deepcopy(base)
    neg_gm45k_codenames["target_tuple"]["device_class_id"] = "class-grizzly"
    neg_gm45k_codenames["target_tuple"]["hardware_revision_id"] = "rev-malibu"
    neg_gm45k_codenames["target_tuple"]["variant_id"] = "var-GM45K"

    return [
        ("positive_canonical_draft_envelope", True, (), pos_draft),
        ("positive_collected_and_aaca_verified_domain", True, (), pos_collected),
        (
            "negative_promote_homologation_established",
            False,
            (AND_HOM_EPISTEMIC_LOCK_VIOLATION,),
            neg_homologation,
        ),
        (
            "negative_promote_device_target_selected",
            False,
            (AND_HOM_EPISTEMIC_LOCK_VIOLATION,),
            neg_device_selected,
        ),
        (
            "negative_self_evaluation_separation_rule_violation",
            False,
            (AND_HOM_SELF_EVALUATION_DETECTED,),
            neg_self_eval_rule,
        ),
        (
            "negative_self_evaluation_evaluator_equals_subject",
            False,
            (AND_HOM_SELF_EVALUATION_DETECTED, AND_HOM_UNKNOWN_FIELD),
            neg_evaluator_eq_subject,
        ),
        (
            "negative_missing_domain_dom01_dom16",
            False,
            (AND_HOM_DOMAIN_COVERAGE_INVALID,),
            neg_missing_dom16,
        ),
        (
            "negative_duplicate_domain_dom01_dom16",
            False,
            (AND_HOM_DOMAIN_COVERAGE_INVALID,),
            neg_duplicate_dom01,
        ),
        (
            "negative_invalid_evidence_id_ev01_ev18",
            False,
            (AND_HOM_EVIDENCE_MANIFEST_INVALID,),
            neg_invalid_ev,
        ),
        (
            "negative_zero_sha256_digest",
            False,
            (AND_HOM_DIGEST_INVALID,),
            neg_zero_sha256,
        ),
        (
            "negative_unknown_extra_field",
            False,
            (AND_HOM_UNKNOWN_FIELD,),
            neg_extra_key,
        ),
        (
            "negative_aos_readonly_ref_tamper",
            False,
            (AND_HOM_AOS_REF_MISMATCH,),
            neg_aos_ref_tamper,
        ),
        (
            "negative_domain_verified_without_aaca",
            False,
            (AND_HOM_SELF_EVALUATION_DETECTED,),
            neg_domain_without_aaca,
        ),
        (
            "negative_forbidden_gm45k_codenames",
            False,
            (AND_HOM_FORBIDDEN_HARDWARE_NAME,),
            neg_gm45k_codenames,
        ),
    ]


def run_self_test(
    *,
    schema_path: Path | None = None,
    aos_schema_path: Path | None = None,
    repo_root: Path | None = None,
) -> EnvelopeVerificationResult:
    """Executa bateria offline determinística de autoteste fail-closed (`--self-test`)."""
    env_schema_path, aos_pkg_path = _resolve_schema_paths(
        schema_path=schema_path,
        aos_schema_path=aos_schema_path,
        repo_root=repo_root,
    )
    envelope_schema, envelope_schema_sha256 = load_strict_json_file(env_schema_path)
    aos_schema, aos_schema_sha256 = load_strict_json_file(aos_pkg_path)

    base_violations = _dedupe_and_sort_violations(
        [
            *validate_aos_package_schema_readonly(aos_schema),
            *validate_envelope_schema_contract(envelope_schema, aos_schema),
        ]
    )

    vector_results: list[SelfTestVectorResult] = []
    self_test_violations: list[EnvelopeViolation] = list(base_violations)

    for name, expected_valid, expected_codes, sample in _build_self_test_vectors():
        res = _verify_payload_with_loaded_schemas(
            sample,
            envelope_schema=envelope_schema,
            envelope_schema_path=env_schema_path,
            envelope_schema_sha256=envelope_schema_sha256,
            aos_schema=aos_schema,
            aos_schema_path=aos_pkg_path,
            aos_schema_sha256=aos_schema_sha256,
            base_schema_violations=base_violations,
        )
        observed_codes = tuple(sorted({v.code for v in res.violations}))
        if expected_valid:
            vec_passed = res.passed and len(res.violations) == 0
            details = (
                "envelope válido aceito sem violações"
                if vec_passed
                else f"envelope válido rejeitado inesperadamente: {observed_codes}"
            )
        else:
            missing_codes = tuple(code for code in expected_codes if code not in observed_codes)
            vec_passed = (not res.passed) and len(missing_codes) == 0
            details = (
                f"rejeitado em modo fail-closed com códigos {list(observed_codes)}"
                if vec_passed
                else f"falha ao rejeitar com códigos esperados {list(expected_codes)}; "
                f"observados={list(observed_codes)}"
            )

        vector_results.append(
            SelfTestVectorResult(
                name=name,
                expected_valid=expected_valid,
                passed=vec_passed,
                expected_codes=expected_codes,
                observed_codes=observed_codes,
                details=details,
            )
        )
        if not vec_passed:
            self_test_violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_TEST_FAILED,
                    f"/self_test/{name}",
                    details,
                )
            )

    f01_negative_cases: tuple[tuple[str, str], ...] = (
        ("negative_f01_nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("negative_f01_ieee754_overflow", '{"value": 1e309}'),
        ("negative_f01_utf8_surrogate", r'{"value": "\ud800"}'),
    )
    for f01_name, raw_payload in f01_negative_cases:
        try:
            loads_strict_json(raw_payload)
            f01_observed: tuple[str, ...] = ()
            f01_passed = False
        except HomologationEnvelopeVerifierError as exc:
            f01_observed = (exc.code,)
            f01_passed = exc.code == AND_HOM_IO_ERROR
        f01_details = (
            f"rejeitado em modo fail-closed com códigos {list(f01_observed)}"
            if f01_passed
            else f"falha ao rejeitar vetor F0.1 com código esperado [{AND_HOM_IO_ERROR!r}]; "
            f"observados={list(f01_observed)}"
        )
        vector_results.append(
            SelfTestVectorResult(
                name=f01_name,
                expected_valid=False,
                passed=f01_passed,
                expected_codes=(AND_HOM_IO_ERROR,),
                observed_codes=f01_observed,
                details=f01_details,
            )
        )
        if not f01_passed:
            self_test_violations.append(
                EnvelopeViolation(
                    AND_HOM_SELF_TEST_FAILED,
                    f"/self_test/{f01_name}",
                    f01_details,
                )
            )

    sorted_violations = _dedupe_and_sort_violations(self_test_violations)
    passed = len(sorted_violations) == 0 and all(vec.passed for vec in vector_results)
    return EnvelopeVerificationResult(
        mode="self_test",
        passed=passed,
        status="SELF_TEST_PASSED" if passed else "REJECTED_FAIL_CLOSED",
        contract_id=CONTRACT_ID,
        envelope_version=ENVELOPE_VERSION,
        protocol_id=PROTOCOL_ID,
        envelope_schema_path=env_schema_path.as_posix(),
        envelope_schema_sha256=envelope_schema_sha256,
        aos_package_schema_path=aos_pkg_path.as_posix(),
        aos_package_schema_sha256=aos_schema_sha256,
        aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
        jsonschema_draft202012_active=_HAS_JSONSCHEMA,
        python_optimize=not __debug__,
        violations=sorted_violations,
        self_test_vectors=tuple(vector_results),
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para o envelope de homologação individual "
            "Android 17 (ARKHE-ANDROID17-HOMOLOGATION-ENVELOPE-v0.1, compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--envelope",
        type=Path,
        default=None,
        help="Caminho para o arquivo JSON do envelope de homologação Android 17 a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline contra o schema Draft 2020-12, "
            "a referência somente leitura AOS-HOMOLOGATION-PACKAGE e vetores positivos/negativos."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o resultado estruturado em JSON determinístico na saída padrão.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para android17-homologation-envelope-v0.1.schema.json "
            "(padrão: docs/contracts/android17-homologation-envelope-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--aos-schema",
        type=Path,
        default=None,
        help=(
            "Caminho opcional somente leitura para AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json "
            "(padrão: docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os.",
    )
    return parser


def _format_result_json(result: EnvelopeVerificationResult) -> str:
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador offline fail-closed."""
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    env_schema_path, aos_pkg_path = _resolve_schema_paths(
        schema_path=args.schema,
        aos_schema_path=args.aos_schema,
        repo_root=args.repo_root,
    )
    mode = "self_test" if args.self_test else "envelope"

    try:
        if args.self_test and args.envelope is not None:
            raise HomologationEnvelopeVerifierError(
                AND_HOM_CLI_USAGE_ERROR,
                "--self-test não pode ser combinado com --envelope",
            )
        if not args.self_test and args.envelope is None:
            raise HomologationEnvelopeVerifierError(
                AND_HOM_CLI_USAGE_ERROR,
                "informe --envelope <caminho> ou utilize --self-test",
            )

        if args.self_test:
            result = run_self_test(
                schema_path=args.schema,
                aos_schema_path=args.aos_schema,
                repo_root=args.repo_root,
            )
        else:
            result = verify_envelope_file(
                args.envelope,
                schema_path=args.schema,
                aos_schema_path=args.aos_schema,
                repo_root=args.repo_root,
            )
    except HomologationEnvelopeVerifierError as exc:
        error_result = EnvelopeVerificationResult(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            contract_id=CONTRACT_ID,
            envelope_version=ENVELOPE_VERSION,
            protocol_id=PROTOCOL_ID,
            envelope_schema_path=env_schema_path.as_posix(),
            envelope_schema_sha256="",
            aos_package_schema_path=aos_pkg_path.as_posix(),
            aos_package_schema_sha256="",
            aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
            jsonschema_draft202012_active=_HAS_JSONSCHEMA,
            python_optimize=not __debug__,
            violations=(EnvelopeViolation(exc.code, "/", exc.message),),
        )
        if args.as_json:
            print(_format_result_json(error_result))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1

    if args.as_json:
        print(_format_result_json(result))
    else:
        print(f"[{result.status}] {result.contract_id} (mode={result.mode})")
        for vec in result.self_test_vectors:
            label = "PASS" if vec.passed else "FAIL"
            print(f"  - [{label}] {vec.name}: {vec.details}")
        for violation in result.violations:
            print(f"  ! [{violation.code}] {violation.path}: {violation.message}", file=sys.stderr)

    return 0 if result.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
