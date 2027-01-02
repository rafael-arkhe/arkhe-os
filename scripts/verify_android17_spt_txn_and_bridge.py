#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para SPT-Txn Android 17 e paridade com a ponte AOS.

Valida determinísticamente em modo fail-closed (compatível com `python3 -O`, zero `assert` nus):
- `docs/contracts/android17-spt-txn-issuance-v0.1.schema.json` (JSON Schema Draft 2020-12 fechado);
- `docs/contracts/android17-aos-bridge-mapping-v0.1.json` (paridade fail-closed Android 17 <-> AOS);
- Referências estritamente somente leitura aos schemas canônicos de `dHi93Ie89Sc`
  (`docs/contracts/AOS-AUTH-001.schema.json` e
  `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`), sem qualquer mutação.

Checagens semânticas explícitas:
1. Parser JSON estrito rejeitando chaves duplicadas, `NaN`/`Infinity`/`-Infinity`, UTF-8 BOM e
   raízes não-objeto.
2. Aritmética monotônica estrita (`monotonic_deadline_ns == issued_at_monotonic_ns + ttl_ns` e
   `monotonic_deadline_ns > issued_at_monotonic_ns`).
3. Teto de delegação (`delegation_depth <= max_delegation_depth <= 8` e coerência com
   `parent_capability_id`).
4. Corte PQC `2028-01-01`: quando `--evaluation-date >= 2028-01-01`, rejeita fail-closed novas
   assinaturas `EdDSA`/`Ed25519` isoladas sem `ML-DSA-65`/híbrido.
5. Paridade fail-closed com `android17-aos-bridge-mapping-v0.1.json`
   (`spt_txn_schema_pqc_ref_aligned == true`, `canonical_aos_pqc_schema_mutated == false`,
   `fail_closed_default == true`).
"""

from __future__ import annotations

import argparse
import copy
import datetime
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

DEFAULT_SPT_SCHEMA_REL = Path("docs/contracts/android17-spt-txn-issuance-v0.1.schema.json")
DEFAULT_BRIDGE_MAPPING_REL = Path("docs/contracts/android17-aos-bridge-mapping-v0.1.json")
DEFAULT_AOS_AUTH_SCHEMA_REL = Path("docs/contracts/AOS-AUTH-001.schema.json")
DEFAULT_AOS_PQC_SCHEMA_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
DEFAULT_AOS_ASFC_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)

JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
CONTRACT_ID = "ARKHE-ANDROID17-AUTHORITY-AND-CAPABILITY-ISSUANCE-CONTRACT-v0.1"
SPT_SCHEMA_VERSION = "aos.android17.spt-txn.issuance.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "arkhe.android17.spt_txn_bridge.verifier_report.v0.1"

AOS_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
AOS_PQC_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
AOS_PQC_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
AOS_ASFC_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.1/"
    "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
AOS_ASFC_CONTRACT_ID = "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1"
AOS_ASFC_SHORT_ID = "ASFC-v0.1"
AOS_ASFC_DELTA_ID = "RA-01.2"
AOS_ASFC_STATE_MACHINE = "AUTHORITY_STATE_MACHINE(scope_id, authority_epoch)"
AOS_ASFC_BOUND_INVARIANTS: tuple[str, ...] = (
    "ASFC-I01",
    "ASFC-I02",
    "ASFC-I03",
    "ASFC-I04",
    "ASFC-I05",
    "ASFC-I06",
)
AOS_READ_ONLY_MUTATION_POLICY = "READ_ONLY_NO_MUTATION"
AOS_BRIDGE_MUTATION_POLICY = "READ_ONLY_NO_MUTATION_OF_CANONICAL_SCHEMAS"

PQC_CUTOFF_DATE = "2028-01-01"
PQC_ED25519_DEPRECATED_UNTIL = "2027-12-31"
PQC_CUTOFF_DATE_OBJ = datetime.date(2028, 1, 1)
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z", re.ASCII)
OPAQUE_HANDLE_RE = re.compile(r"\Aspt-opaque:[0-9a-f]{32,128}\Z", re.ASCII)

EXPECTED_STATUS_LOCKS: dict[str, str] = {
    "SPT_TXN_BINDING": "PROPOSED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "DEVICE_TARGET": "NOT_SELECTED",
    "FREEZE": "NOT_AUTHORIZED",
}

ROOT_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "schema_version",
        "contract_id",
        "immutable_contract_refs",
        "spt_txn_id",
        "representation_mode",
        "decision",
        "denial_reason",
        "bound_principal_id",
        "capability_id",
        "issuer_id",
        "policy_version",
        "authority_scope",
        "arguments_digest",
        "nonce",
        "process_start_identity",
        "issued_at_monotonic_ns",
        "monotonic_deadline_ns",
        "ttl_ns",
        "max_uses",
        "atomic_reservation_required",
        "delegable",
        "parent_capability_id",
        "delegation_depth",
        "max_delegation_depth",
        "revocation_binding",
        "approval_reference",
        "opaque_handle_ref",
        "binding_proof",
    }
)

SUBOBJECT_ALLOWED_KEYS: dict[str, frozenset[str]] = {
    "immutable_contract_refs": frozenset({"auth", "pqc_transition_policy"}),
    "authority_scope": frozenset(
        {
            "resource_scope",
            "permitted_actions",
            "scope_validation_profile_id",
            "scope_validation_profile_version",
        }
    ),
    "process_start_identity": frozenset({"pid", "start_time_ns", "boot_id"}),
    "revocation_binding": frozenset(
        {
            "revocation_handle",
            "revocation_epoch",
            "revocation_check_mode",
            "cache_override_permitted",
            "fail_closed_result_code",
        }
    ),
    "approval_reference": frozenset(
        {
            "approval_id",
            "approver_principal_id",
            "bound_arguments_digest",
            "bound_capability_id",
            "approved_at_ns",
            "signature",
        }
    ),
    "binding_proof": frozenset({"algorithm", "key_id", "value", "pqc_transition_compliance"}),
}

PQC_COMPLIANCE_ALLOWED_KEYS: frozenset[str] = frozenset(
    {
        "policy_id",
        "policy_schema_id",
        "cutoff_date",
        "ed25519_deprecated_until",
        "target_c14n_profile",
    }
)

# Catálogo fechado de códigos de violação fail-closed (`AND_SPT_*`).
AND_SPT_MONOTONIC_ARITHMETIC_INVALID = "AND_SPT_MONOTONIC_ARITHMETIC_INVALID"
AND_SPT_DELEGATION_DEPTH_EXCEEDED = "AND_SPT_DELEGATION_DEPTH_EXCEEDED"
AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN = "AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN"
AND_SPT_BRIDGE_PARITY_MISMATCH = "AND_SPT_BRIDGE_PARITY_MISMATCH"
AND_SPT_UNKNOWN_FIELD = "AND_SPT_UNKNOWN_FIELD"
AND_SPT_AOS_REF_TAMPER = "AND_SPT_AOS_REF_TAMPER"
AND_SPT_SCHEMA_ERROR = "AND_SPT_SCHEMA_ERROR"
AND_SPT_JSON_PARSE_ERROR = "AND_SPT_JSON_PARSE_ERROR"
AND_SPT_CLI_USAGE_ERROR = "AND_SPT_CLI_USAGE_ERROR"
AND_SPT_IO_ERROR = "AND_SPT_IO_ERROR"
AND_SPT_SELF_TEST_FAILED = "AND_SPT_SELF_TEST_FAILED"

CLOSED_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        AND_SPT_MONOTONIC_ARITHMETIC_INVALID,
        AND_SPT_DELEGATION_DEPTH_EXCEEDED,
        AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN,
        AND_SPT_BRIDGE_PARITY_MISMATCH,
        AND_SPT_UNKNOWN_FIELD,
        AND_SPT_AOS_REF_TAMPER,
        AND_SPT_SCHEMA_ERROR,
        AND_SPT_JSON_PARSE_ERROR,
        AND_SPT_CLI_USAGE_ERROR,
        AND_SPT_IO_ERROR,
        AND_SPT_SELF_TEST_FAILED,
    }
)


class SptTxnVerifierError(ValueError):
    """Erro fail-closed com código fechado `AND_SPT_*`."""

    def __init__(self, code: str, message: str) -> None:
        normalized_code = code if code in CLOSED_VIOLATION_CODES else AND_SPT_SCHEMA_ERROR
        super().__init__(f"{normalized_code}: {message}")
        self.code = normalized_code
        self.message = message


@dataclass(frozen=True)
class SptTxnViolation:
    """Violação fail-closed determinística emitida pelo verificador."""

    code: str
    path: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {
            "code": self.code,
            "message": self.message,
            "path": self.path,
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
            "details": self.details,
            "expected_codes": list(self.expected_codes),
            "expected_valid": self.expected_valid,
            "name": self.name,
            "observed_codes": list(self.observed_codes),
            "passed": self.passed,
        }


@dataclass(frozen=True)
class SptTxnVerificationResult:
    """Estrutura determinística do relatório JSON emitido pelo verificador CLI."""

    mode: str
    passed: bool
    status: str
    contract_id: str
    spt_schema_path: str
    spt_schema_sha256: str
    bridge_mapping_path: str
    bridge_mapping_sha256: str
    aos_auth_schema_path: str
    aos_auth_schema_sha256: str
    aos_pqc_schema_path: str
    aos_pqc_schema_sha256: str
    evaluation_date: str | None
    pqc_cutoff_date: str
    aos_reference_policy: str
    jsonschema_draft202012_active: bool
    python_optimize: bool
    status_locks: Mapping[str, str]
    violations: tuple[SptTxnViolation, ...]
    self_test_vectors: tuple[SelfTestVectorResult, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "aos_auth_schema_path": self.aos_auth_schema_path,
            "aos_auth_schema_sha256": self.aos_auth_schema_sha256,
            "aos_pqc_schema_path": self.aos_pqc_schema_path,
            "aos_pqc_schema_sha256": self.aos_pqc_schema_sha256,
            "aos_reference_policy": self.aos_reference_policy,
            "bridge_mapping_path": self.bridge_mapping_path,
            "bridge_mapping_sha256": self.bridge_mapping_sha256,
            "contract_id": self.contract_id,
            "evaluation_date": self.evaluation_date,
            "jsonschema_draft202012_active": self.jsonschema_draft202012_active,
            "mode": self.mode,
            "passed": self.passed,
            "pqc_cutoff_date": self.pqc_cutoff_date,
            "python_optimize": self.python_optimize,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "spt_schema_path": self.spt_schema_path,
            "spt_schema_sha256": self.spt_schema_sha256,
            "status": self.status,
            "status_locks": dict(sorted(self.status_locks.items())),
            "violations": [violation.to_dict() for violation in self.violations],
        }
        if self.self_test_vectors:
            positive_count = sum(1 for vec in self.self_test_vectors if vec.expected_valid)
            negative_count = sum(1 for vec in self.self_test_vectors if not vec.expected_valid)
            payload["self_test_summary"] = {
                "negative_vectors": negative_count,
                "passed_vectors": sum(1 for vec in self.self_test_vectors if vec.passed),
                "positive_vectors": positive_count,
                "total_vectors": len(self.self_test_vectors),
                "vectors": [vec.to_dict() for vec in self.self_test_vectors],
            }
        return payload


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito conforme AACA/F0.1 via helper SSOT `scripts/_strict_json_f01.py`."""
    try:
        return loads_strict_json_f01(raw)
    except StrictJsonF01Error as exc:
        raise SptTxnVerifierError(
            AND_SPT_JSON_PARSE_ERROR,
            exc.message,
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise SptTxnVerifierError(
            AND_SPT_IO_ERROR,
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise SptTxnVerifierError(
            AND_SPT_IO_ERROR,
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise SptTxnVerifierError(
            AND_SPT_JSON_PARSE_ERROR,
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise SptTxnVerifierError(
            AND_SPT_JSON_PARSE_ERROR,
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise SptTxnVerifierError(
            AND_SPT_JSON_PARSE_ERROR,
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise SptTxnVerifierError(
            AND_SPT_JSON_PARSE_ERROR,
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def parse_iso_date(raw_date: str) -> datetime.date:
    """Valida data ISO estrita YYYY-MM-DD (calendário real)."""
    if not isinstance(raw_date, str) or not ISO_DATE_RE.fullmatch(raw_date):
        raise SptTxnVerifierError(
            AND_SPT_CLI_USAGE_ERROR,
            f"data inválida (esperado YYYY-MM-DD): {raw_date!r}",
        )
    try:
        return datetime.date.fromisoformat(raw_date)
    except ValueError as exc:
        raise SptTxnVerifierError(
            AND_SPT_CLI_USAGE_ERROR,
            f"data de calendário inválida: {raw_date!r} ({exc})",
        ) from exc


def _resolve_paths(
    *,
    schema_path: Path | None,
    bridge_path: Path | None,
    repo_root: Path,
) -> tuple[Path, Path, Path, Path]:
    spt_schema = schema_path if schema_path is not None else (repo_root / DEFAULT_SPT_SCHEMA_REL)
    bridge_mapping = (
        bridge_path if bridge_path is not None else (repo_root / DEFAULT_BRIDGE_MAPPING_REL)
    )
    aos_auth = repo_root / DEFAULT_AOS_AUTH_SCHEMA_REL
    aos_pqc = repo_root / DEFAULT_AOS_PQC_SCHEMA_REL
    return spt_schema, bridge_mapping, aos_auth, aos_pqc


def _dedupe_and_sort_violations(
    violations: Sequence[SptTxnViolation],
) -> tuple[SptTxnViolation, ...]:
    seen: set[tuple[str, str, str]] = set()
    unique: list[SptTxnViolation] = []
    for item in violations:
        key = (item.code, item.path, item.message)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda item: (item.code, item.path, item.message))
    return tuple(unique)


def _is_inside_conditional_branch(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else", "contains"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[SptTxnViolation],
) -> None:
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and not (
            _is_inside_conditional_branch(pointer)
        ):
            if node.get("additionalProperties") is not False:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_SCHEMA_ERROR,
                        pointer or "/",
                        "nó de objeto no schema SPT-Txn deve impor additionalProperties: false",
                    )
                )
        for key, value in node.items():
            if key in {"x-arkhe-contract", "x-aos-contract"}:
                continue
            child_pointer = f"{pointer}/{key}" if pointer else f"/{key}"
            _check_all_object_nodes_closed(value, child_pointer, violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            child_pointer = f"{pointer}/{idx}" if pointer else f"/{idx}"
            _check_all_object_nodes_closed(item, child_pointer, violations)


def _validate_spt_schema_and_aos_refs(
    spt_schema: dict[str, Any],
    aos_auth_schema: dict[str, Any],
    aos_pqc_schema: dict[str, Any],
) -> tuple[list[SptTxnViolation], dict[str, str]]:
    """Valida fechamento Draft 2020-12 do schema SPT-Txn e paridade read-only com AOS."""
    violations: list[SptTxnViolation] = []

    if spt_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            SptTxnViolation(
                AND_SPT_SCHEMA_ERROR,
                "/$schema",
                f"$schema inválido em SPT-Txn: {spt_schema.get('$schema')!r}",
            )
        )

    if _HAS_JSONSCHEMA and Draft202012Validator is not None:
        try:
            Draft202012Validator.check_schema(spt_schema)
        except SchemaError as exc:
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/",
                    f"Draft202012Validator.check_schema falhou: {exc.message}",
                )
            )

    _check_all_object_nodes_closed(spt_schema, "", violations)

    auth_id = aos_auth_schema.get("$id")
    pqc_id = aos_pqc_schema.get("$id")
    pqc_x_aos = aos_pqc_schema.get("x-aos-contract", {})
    if auth_id != AOS_AUTH_SCHEMA_ID:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/aos_auth/$id",
                f"$id de AOS-AUTH-001 divergente: {auth_id!r}",
            )
        )
    if pqc_id != AOS_PQC_SCHEMA_ID:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/aos_pqc/$id",
                f"$id de AOS-PQC-TRANSITION-POLICY-v0.1 divergente: {pqc_id!r}",
            )
        )

    # Verifica constantes de immutable_contract_refs no schema SPT-Txn
    imm_props = (
        spt_schema.get("properties", {}).get("immutable_contract_refs", {}).get("properties", {})
    )
    if imm_props.get("auth", {}).get("const") != AOS_AUTH_SCHEMA_ID:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/properties/immutable_contract_refs/properties/auth/const",
                "const de immutable_contract_refs.auth diverge de AOS-AUTH-001.schema.json",
            )
        )
    if imm_props.get("pqc_transition_policy", {}).get("const") != AOS_PQC_SCHEMA_ID:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/properties/immutable_contract_refs/properties/pqc_transition_policy/const",
                "const de immutable_contract_refs.pqc_transition_policy diverge de AOS-PQC-TRANSITION-POLICY-v0.1",
            )
        )

    # Verifica enums canônicos de AOS-AUTH-001
    spt_decisions = spt_schema.get("$defs", {}).get("AosAuthDecision", {}).get("enum")
    auth_decisions = aos_auth_schema.get("properties", {}).get("decision", {}).get("enum")
    if spt_decisions != auth_decisions:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/$defs/AosAuthDecision/enum",
                f"AosAuthDecision diverge de AOS-AUTH-001: {spt_decisions!r} != {auth_decisions!r}",
            )
        )

    spt_algs = spt_schema.get("$defs", {}).get("AosAuthSignatureAlgorithm", {}).get("enum")
    auth_algs = (
        aos_auth_schema.get("properties", {})
        .get("signature", {})
        .get("properties", {})
        .get("algorithm", {})
        .get("enum")
    )
    if spt_algs != auth_algs:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/$defs/AosAuthSignatureAlgorithm/enum",
                f"AosAuthSignatureAlgorithm diverge de AOS-AUTH-001: {spt_algs!r} != {auth_algs!r}",
            )
        )

    auth_max_depth = (
        aos_auth_schema.get("properties", {}).get("delegation_depth", {}).get("maximum")
    )
    for field_name in ("delegation_depth", "max_delegation_depth"):
        field_max = spt_schema.get("properties", {}).get(field_name, {}).get("maximum")
        if field_max != auth_max_depth:
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    f"/properties/{field_name}/maximum",
                    f"{field_name}.maximum ({field_max!r}) diverge de AOS-AUTH-001 ({auth_max_depth!r})",
                )
            )

    # Verifica metadados read-only de PQC e travas epistêmicas em x-arkhe-contract
    x_arkhe = spt_schema.get("x-arkhe-contract", {})
    pqc_meta = x_arkhe.get("pqc_transition_policy")
    if not isinstance(pqc_meta, dict):
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/x-arkhe-contract/pqc_transition_policy",
                "bloco x-arkhe-contract.pqc_transition_policy ausente no schema SPT-Txn",
            )
        )
    else:
        if pqc_meta.get("consumption_mode") != AOS_READ_ONLY_MUTATION_POLICY:
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    "/x-arkhe-contract/pqc_transition_policy/consumption_mode",
                    "consumption_mode deve permanecer estritamente em READ_ONLY_NO_MUTATION",
                )
            )
        if pqc_meta.get("schema_id") != AOS_PQC_SCHEMA_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    "/x-arkhe-contract/pqc_transition_policy/schema_id",
                    "schema_id PQC no schema SPT-Txn diverge de AOS-PQC-TRANSITION-POLICY-v0.1",
                )
            )
        for field_name in (
            "cutoff_date",
            "ed25519_deprecated_until",
            "ed25519_sign_disallowed_from",
            "ed25519_post_cutoff_verify_mode",
            "ed25519_post_cutoff_verify_requirement",
        ):
            if pqc_meta.get(field_name) != pqc_x_aos.get(field_name):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        f"/x-arkhe-contract/pqc_transition_policy/{field_name}",
                        f"campo PQC {field_name!r} no schema SPT-Txn diverge de AOS-PQC-TRANSITION-POLICY-v0.1",
                    )
                )

    observed_locks: dict[str, str] = {}
    raw_locks = x_arkhe.get("status_locks")
    if isinstance(raw_locks, dict):
        for lock_key, expected_val in EXPECTED_STATUS_LOCKS.items():
            actual_val = raw_locks.get(lock_key)
            if isinstance(actual_val, str):
                observed_locks[lock_key] = actual_val
            if actual_val != expected_val:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        f"/x-arkhe-contract/status_locks/{lock_key}",
                        f"trava obrigatória {lock_key} adulterada: esperado {expected_val!r}, obtido {actual_val!r}",
                    )
                )
    else:
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/x-arkhe-contract/status_locks",
                "x-arkhe-contract.status_locks ausente no schema SPT-Txn",
            )
        )

    return violations, observed_locks or dict(EXPECTED_STATUS_LOCKS)


def validate_bridge_parity(
    bridge_mapping: dict[str, Any],
    spt_schema: dict[str, Any],
    aos_auth_schema: dict[str, Any],
    aos_pqc_schema: dict[str, Any],
    aos_asfc_schema: dict[str, Any] | None = None,
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> list[SptTxnViolation]:
    """Valida paridade fail-closed de android17-aos-bridge-mapping-v0.1.json."""
    violations: list[SptTxnViolation] = []

    sources = bridge_mapping.get("canonical_contract_sources", {})
    if sources.get("source_loop_id") != "dHi93Ie89Sc":
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/canonical_contract_sources/source_loop_id",
                "source_loop_id deve permanecer em 'dHi93Ie89Sc'",
            )
        )
    if sources.get("mutation_policy") != AOS_BRIDGE_MUTATION_POLICY:
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/canonical_contract_sources/mutation_policy",
                f"mutation_policy deve ser {AOS_BRIDGE_MUTATION_POLICY!r}",
            )
        )

    epistemic = bridge_mapping.get("epistemic_policy", {})
    if epistemic.get("fail_closed_default") is not True:
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/epistemic_policy/fail_closed_default",
                "epistemic_policy.fail_closed_default deve ser estritamente true",
            )
        )
    if epistemic.get("unknown_field_or_enum_policy") != "REJECT_FAIL_CLOSED":
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/epistemic_policy/unknown_field_or_enum_policy",
                "epistemic_policy.unknown_field_or_enum_policy deve ser 'REJECT_FAIL_CLOSED'",
            )
        )

    pqc_ref = bridge_mapping.get("aos_pqc_transition_policy_ref")
    pqc_x_aos = aos_pqc_schema.get("x-aos-contract", {})
    spt_pqc = spt_schema.get("x-arkhe-contract", {}).get("pqc_transition_policy", {})

    if not isinstance(pqc_ref, dict):
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/aos_pqc_transition_policy_ref",
                "bloco aos_pqc_transition_policy_ref ausente no bridge mapping",
            )
        )
    else:
        if pqc_ref.get("spt_txn_schema_pqc_ref_aligned") is not True:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_pqc_transition_policy_ref/spt_txn_schema_pqc_ref_aligned",
                    "spt_txn_schema_pqc_ref_aligned deve ser estritamente true",
                )
            )
        if pqc_ref.get("canonical_aos_pqc_schema_mutated") is not False:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_pqc_transition_policy_ref/canonical_aos_pqc_schema_mutated",
                    "canonical_aos_pqc_schema_mutated deve ser estritamente false",
                )
            )
        if pqc_ref.get("access_mode") != "READ_ONLY":
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_pqc_transition_policy_ref/access_mode",
                    "access_mode em aos_pqc_transition_policy_ref deve ser 'READ_ONLY'",
                )
            )
        if pqc_ref.get("mutation_policy") != AOS_BRIDGE_MUTATION_POLICY:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_pqc_transition_policy_ref/mutation_policy",
                    f"mutation_policy em aos_pqc_transition_policy_ref deve ser {AOS_BRIDGE_MUTATION_POLICY!r}",
                )
            )
        if pqc_ref.get("isolated_ed25519_post_cutoff_action") != "REJECT_FAIL_CLOSED":
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_pqc_transition_policy_ref/isolated_ed25519_post_cutoff_action",
                    "isolated_ed25519_post_cutoff_action deve ser 'REJECT_FAIL_CLOSED'",
                )
            )
        for field_name in (
            "cutoff_date",
            "ed25519_deprecated_until",
            "ed25519_sign_disallowed_from",
        ):
            bridge_val = pqc_ref.get(field_name)
            if bridge_val != pqc_x_aos.get(field_name) or bridge_val != spt_pqc.get(field_name):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_BRIDGE_PARITY_MISMATCH,
                        f"/aos_pqc_transition_policy_ref/{field_name}",
                        f"paridade PQC quebrada em {field_name!r}: bridge={bridge_val!r}, "
                        f"aos_pqc={pqc_x_aos.get(field_name)!r}, spt_schema={spt_pqc.get(field_name)!r}",
                    )
                )

    auth_decisions = aos_auth_schema.get("properties", {}).get("decision", {}).get("enum")
    bridge_decisions = bridge_mapping.get("p2_action_gate_to_aos_auth", {}).get(
        "canonical_decision_enum"
    )
    if bridge_decisions != auth_decisions:
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/p2_action_gate_to_aos_auth/canonical_decision_enum",
                "canonical_decision_enum do bridge diverge de AOS-AUTH-001.schema.json",
            )
        )

    # Verifica existência, $id e imutabilidade (read-only) da referência ASFC-v0.1 (RA-01.2)
    expected_asfc_rel = DEFAULT_AOS_ASFC_SCHEMA_REL.as_posix()
    schemas_map = sources.get("schemas")
    if not isinstance(schemas_map, dict) or schemas_map.get(AOS_ASFC_SHORT_ID) != expected_asfc_rel:
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/canonical_contract_sources/schemas/ASFC-v0.1",
                f"referência read-only {AOS_ASFC_SHORT_ID} ausente ou divergente em "
                f"canonical_contract_sources.schemas (esperado {expected_asfc_rel!r})",
            )
        )

    resolved_asfc_schema = aos_asfc_schema
    if resolved_asfc_schema is None:
        asfc_path = repo_root / DEFAULT_AOS_ASFC_SCHEMA_REL
        try:
            resolved_asfc_schema, _ = load_strict_json_file(asfc_path)
        except SptTxnVerifierError as exc:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/canonical_contract_sources/schemas/ASFC-v0.1",
                    f"schema canônico ASFC-v0.1 indisponível para leitura: {exc.message}",
                )
            )
            resolved_asfc_schema = None

    if resolved_asfc_schema is not None:
        asfc_schema_id = resolved_asfc_schema.get("$id")
        if asfc_schema_id != AOS_ASFC_SCHEMA_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    "/aos_asfc/$id",
                    f"$id de ASFC-v0.1 divergente: {asfc_schema_id!r}",
                )
            )

    if "asfc_v01_ref" in bridge_mapping:
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/asfc_v01_ref",
                "chave top-level duplicada 'asfc_v01_ref' não pode coexistir com "
                "aos_asfc_serialization_fencing_ref (SSOT única ASFC-v0.1)",
            )
        )

    asfc_ref = bridge_mapping.get("aos_asfc_serialization_fencing_ref")
    if not isinstance(asfc_ref, dict):
        violations.append(
            SptTxnViolation(
                AND_SPT_BRIDGE_PARITY_MISMATCH,
                "/aos_asfc_serialization_fencing_ref",
                "bloco read-only aos_asfc_serialization_fencing_ref ausente no bridge mapping",
            )
        )
    else:
        asfc_x_arkhe = (
            resolved_asfc_schema.get("x-arkhe-contract", {})
            if isinstance(resolved_asfc_schema, dict)
            else {}
        )
        if asfc_ref.get("target_contract") != AOS_ASFC_CONTRACT_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/target_contract",
                    f"target_contract em aos_asfc_serialization_fencing_ref deve ser {AOS_ASFC_CONTRACT_ID!r}",
                )
            )
        if asfc_ref.get("short_id") != AOS_ASFC_SHORT_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/short_id",
                    f"short_id em aos_asfc_serialization_fencing_ref deve ser {AOS_ASFC_SHORT_ID!r}",
                )
            )
        if asfc_ref.get("delta_id") != AOS_ASFC_DELTA_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/delta_id",
                    f"delta_id em aos_asfc_serialization_fencing_ref deve ser {AOS_ASFC_DELTA_ID!r}",
                )
            )
        if asfc_ref.get("target_schema_path") != expected_asfc_rel:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/target_schema_path",
                    f"target_schema_path em aos_asfc_serialization_fencing_ref deve ser {expected_asfc_rel!r}",
                )
            )
        expected_asfc_id = (
            resolved_asfc_schema.get("$id")
            if isinstance(resolved_asfc_schema, dict)
            else AOS_ASFC_SCHEMA_ID
        )
        if asfc_ref.get("target_schema_id") != AOS_ASFC_SCHEMA_ID or (
            asfc_ref.get("target_schema_id") != expected_asfc_id
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/target_schema_id",
                    "target_schema_id em aos_asfc_serialization_fencing_ref diverge de ASFC-v0.1",
                )
            )
        if asfc_ref.get("access_mode") != "READ_ONLY":
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/access_mode",
                    "access_mode em aos_asfc_serialization_fencing_ref deve ser 'READ_ONLY'",
                )
            )
        if asfc_ref.get("mutation_policy") != AOS_BRIDGE_MUTATION_POLICY:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/mutation_policy",
                    f"mutation_policy em aos_asfc_serialization_fencing_ref deve ser {AOS_BRIDGE_MUTATION_POLICY!r}",
                )
            )
        if asfc_ref.get("canonical_asfc_schema_mutated") is not False:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/canonical_asfc_schema_mutated",
                    "canonical_asfc_schema_mutated deve ser estritamente false",
                )
            )
        trace_matrix = (
            asfc_x_arkhe.get("ra_01_2_traceability_matrix", {})
            if isinstance(asfc_x_arkhe, dict)
            else {}
        )
        if asfc_ref.get("gate_g0_mutation_allowed") is not False or (
            isinstance(trace_matrix, dict)
            and "gate_g0_mutation_allowed" in trace_matrix
            and asfc_ref.get("gate_g0_mutation_allowed")
            != trace_matrix.get("gate_g0_mutation_allowed")
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/gate_g0_mutation_allowed",
                    "gate_g0_mutation_allowed em aos_asfc_serialization_fencing_ref deve ser "
                    "estritamente false",
                )
            )
        if asfc_ref.get("authority_state_machine") != AOS_ASFC_STATE_MACHINE:
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/authority_state_machine",
                    f"authority_state_machine deve ser {AOS_ASFC_STATE_MACHINE!r}",
                )
            )
        if asfc_ref.get("bound_invariants") != list(AOS_ASFC_BOUND_INVARIANTS):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/bound_invariants",
                    "bound_invariants deve cobrir exatamente ASFC-I01..ASFC-I06",
                )
            )
        if asfc_x_arkhe and (
            asfc_ref.get("accepted_revocation_models")
            != asfc_x_arkhe.get("accepted_revocation_models")
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/accepted_revocation_models",
                    "accepted_revocation_models diverge do schema canônico ASFC-v0.1",
                )
            )
        if asfc_x_arkhe and (
            asfc_ref.get("rejected_revocation_models")
            != asfc_x_arkhe.get("rejected_revocation_models")
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/rejected_revocation_models",
                    "rejected_revocation_models diverge do schema canônico ASFC-v0.1",
                )
            )
        plane_mappings = asfc_ref.get("android17_plane_mappings")
        if not isinstance(plane_mappings, dict):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/android17_plane_mappings",
                    "android17_plane_mappings ausente em aos_asfc_serialization_fencing_ref",
                )
            )
        else:
            rev_epoch_map = plane_mappings.get("revocation_epoch_binding", {})
            sync_rev_map = plane_mappings.get("synchronous_revocation_binding", {})
            if (
                not isinstance(rev_epoch_map, dict)
                or rev_epoch_map.get("source_field") != "revocation_binding.revocation_epoch"
                or rev_epoch_map.get("source_planes") != ["P2"]
                or rev_epoch_map.get("target_construct") != AOS_ASFC_STATE_MACHINE
            ):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_BRIDGE_PARITY_MISMATCH,
                        "/aos_asfc_serialization_fencing_ref/android17_plane_mappings/revocation_epoch_binding",
                        "mapeamento de revocation_binding.revocation_epoch (P2) para AUTHORITY_STATE_MACHINE divergente",
                    )
                )
            if (
                not isinstance(sync_rev_map, dict)
                or sync_rev_map.get("source_mode") != "SYNCHRONOUS_AUTHORITATIVE"
                or sync_rev_map.get("source_planes") != ["P2", "P4"]
                or sync_rev_map.get("target_construct") != AOS_ASFC_STATE_MACHINE
            ):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_BRIDGE_PARITY_MISMATCH,
                        "/aos_asfc_serialization_fencing_ref/android17_plane_mappings/synchronous_revocation_binding",
                        "mapeamento de SYNCHRONOUS_AUTHORITATIVE (P2/P4) para AUTHORITY_STATE_MACHINE divergente",
                    )
                )

        asfc_locks = asfc_ref.get("epistemic_locks")
        expected_schema_locks = (
            asfc_x_arkhe.get("epistemic_locks") if isinstance(asfc_x_arkhe, dict) else None
        )
        if (
            not isinstance(asfc_locks, dict)
            or asfc_locks.get("epistemic_status") != "SPECIFIED_DRAFT"
            or asfc_locks.get("CROSS_CONTRACT_SEMANTIC_CONSISTENCY") != "NOT_ESTABLISHED"
            or asfc_locks.get("FORMAL_VERIFICATION") != "NOT_PERFORMED"
            or asfc_locks.get("IMPLEMENTATION") != "NOT_AUTHORIZED"
            or asfc_locks.get("FREEZE") != "NOT_AUTHORIZED"
            or (isinstance(expected_schema_locks, dict) and asfc_locks != expected_schema_locks)
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_BRIDGE_PARITY_MISMATCH,
                    "/aos_asfc_serialization_fencing_ref/epistemic_locks",
                    "epistemic_locks em aos_asfc_serialization_fencing_ref deve preservar "
                    "paridade literal com ASFC-v0.1 (epistemic_status=SPECIFIED_DRAFT, "
                    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY=NOT_ESTABLISHED, "
                    "FORMAL_VERIFICATION=NOT_PERFORMED, "
                    "IMPLEMENTATION=NOT_AUTHORIZED e FREEZE=NOT_AUTHORIZED)",
                )
            )

    return violations


def _format_json_pointer(path_parts: Sequence[Any]) -> str:
    if not path_parts:
        return "/"
    return "/" + "/".join(str(part) for part in path_parts)


def _classify_schema_validation_error(err: Any) -> str:
    validator_name = getattr(err, "validator", "")
    path_parts = [str(part) for part in getattr(err, "absolute_path", ())]
    if validator_name == "additionalProperties":
        return AND_SPT_UNKNOWN_FIELD
    if path_parts and path_parts[0] == "immutable_contract_refs":
        return AND_SPT_AOS_REF_TAMPER
    if "pqc_transition_compliance" in path_parts:
        return AND_SPT_AOS_REF_TAMPER
    return AND_SPT_SCHEMA_ERROR


def _contains_line_break(value: Any) -> bool:
    return isinstance(value, str) and ("\n" in value or "\r" in value)


def _contains_c0_control_char(value: Any) -> bool:
    return isinstance(value, str) and any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _reject_newlines_in_payload_strings(
    node: Any,
    path_parts: tuple[Any, ...],
    violations: list[SptTxnViolation],
) -> None:
    """Rejeita fail-closed caracteres de controle C0 (0x00..0x1f e 0x7f, incluindo \\n/\\r) em escalares textuais."""
    if isinstance(node, str):
        if _contains_line_break(node):
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    _format_json_pointer(path_parts),
                    "quebra de linha (\\n ou \\r) proibida em campo escalar textual do payload SPT-Txn (fail-closed)",
                )
            )
        elif _contains_c0_control_char(node):
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    _format_json_pointer(path_parts),
                    "caractere de controle C0 (0x00..0x1f ou 0x7f) proibido em campo escalar textual do payload SPT-Txn (fail-closed)",
                )
            )
    elif isinstance(node, dict):
        for key, value in node.items():
            _reject_newlines_in_payload_strings(value, (*path_parts, key), violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _reject_newlines_in_payload_strings(item, (*path_parts, idx), violations)


def _validate_payload_structural_fallback(
    payload: dict[str, Any],
    violations: list[SptTxnViolation],
) -> None:
    """Checagens estruturais puras em Python (garante fail-closed mesmo sem jsonschema)."""
    unknown_root = sorted(set(payload.keys()) - ROOT_ALLOWED_KEYS)
    for key in unknown_root:
        violations.append(
            SptTxnViolation(
                AND_SPT_UNKNOWN_FIELD,
                f"/{key}",
                f"campo desconhecido proibido na raiz do payload SPT-Txn: {key!r}",
            )
        )

    for sub_key, allowed_keys in SUBOBJECT_ALLOWED_KEYS.items():
        sub_val = payload.get(sub_key)
        if isinstance(sub_val, dict):
            for extra in sorted(set(sub_val.keys()) - allowed_keys):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_UNKNOWN_FIELD,
                        f"/{sub_key}/{extra}",
                        f"campo desconhecido proibido em {sub_key}: {extra!r}",
                    )
                )

    binding_proof = payload.get("binding_proof")
    if isinstance(binding_proof, dict):
        compliance = binding_proof.get("pqc_transition_compliance")
        if isinstance(compliance, dict):
            for extra in sorted(set(compliance.keys()) - PQC_COMPLIANCE_ALLOWED_KEYS):
                violations.append(
                    SptTxnViolation(
                        AND_SPT_UNKNOWN_FIELD,
                        f"/binding_proof/pqc_transition_compliance/{extra}",
                        f"campo desconhecido proibido em pqc_transition_compliance: {extra!r}",
                    )
                )

    rev_binding = payload.get("revocation_binding")
    if isinstance(rev_binding, dict):
        if rev_binding.get("cache_override_permitted") is not False:
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/revocation_binding/cache_override_permitted",
                    "cache_override_permitted deve ser estritamente false (AUT-I07)",
                )
            )
        if rev_binding.get("revocation_check_mode") != "SYNCHRONOUS_AUTHORITATIVE":
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/revocation_binding/revocation_check_mode",
                    "revocation_check_mode deve ser 'SYNCHRONOUS_AUTHORITATIVE'",
                )
            )

    rep_mode = payload.get("representation_mode")
    opaque_ref = payload.get("opaque_handle_ref")
    if rep_mode == "OPAQUE_AUTHORITY_HANDLE":
        if not isinstance(opaque_ref, str) or not OPAQUE_HANDLE_RE.fullmatch(opaque_ref):
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/opaque_handle_ref",
                    f"opaque_handle_ref malformado para OPAQUE_AUTHORITY_HANDLE: {opaque_ref!r}",
                )
            )
    elif rep_mode == "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION":
        if opaque_ref is not None:
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/opaque_handle_ref",
                    "opaque_handle_ref deve ser null no modo SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
                )
            )
        if not isinstance(binding_proof, dict):
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/binding_proof",
                    "binding_proof obrigatório no modo SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
                )
            )


def _validate_payload_semantics(
    payload: dict[str, Any],
    *,
    evaluation_date_obj: datetime.date | None,
    auth_max_depth: int,
    pqc_cutoff_obj: datetime.date,
    violations: list[SptTxnViolation],
) -> None:
    """Impõe invariantes semânticos fail-closed do envelope SPT-Txn."""
    # 1. Referências imutáveis AOS (read-only, anti-tamper)
    imm_refs = payload.get("immutable_contract_refs")
    if not isinstance(imm_refs, dict):
        violations.append(
            SptTxnViolation(
                AND_SPT_AOS_REF_TAMPER,
                "/immutable_contract_refs",
                "immutable_contract_refs ausente ou inválido",
            )
        )
    else:
        if imm_refs.get("auth") != AOS_AUTH_SCHEMA_ID:
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    "/immutable_contract_refs/auth",
                    f"referência auth adulterada: {imm_refs.get('auth')!r}",
                )
            )
        if (
            "pqc_transition_policy" in imm_refs
            and imm_refs.get("pqc_transition_policy") != AOS_PQC_SCHEMA_ID
        ):
            violations.append(
                SptTxnViolation(
                    AND_SPT_AOS_REF_TAMPER,
                    "/immutable_contract_refs/pqc_transition_policy",
                    "referência pqc_transition_policy adulterada: "
                    f"{imm_refs.get('pqc_transition_policy')!r}",
                )
            )

    # 2. Aritmética monotônica estrita
    issued_ns = payload.get("issued_at_monotonic_ns")
    deadline_ns = payload.get("monotonic_deadline_ns")
    ttl_ns = payload.get("ttl_ns")
    if not (_is_strict_int(issued_ns) and _is_strict_int(deadline_ns) and _is_strict_int(ttl_ns)):
        violations.append(
            SptTxnViolation(
                AND_SPT_MONOTONIC_ARITHMETIC_INVALID,
                "/monotonic_deadline_ns",
                "issued_at_monotonic_ns, monotonic_deadline_ns e ttl_ns devem ser inteiros estritos",
            )
        )
    else:
        if issued_ns < 1 or ttl_ns < 1 or deadline_ns <= issued_ns:
            violations.append(
                SptTxnViolation(
                    AND_SPT_MONOTONIC_ARITHMETIC_INVALID,
                    "/monotonic_deadline_ns",
                    f"invariante monotônico violado: issued={issued_ns}, ttl={ttl_ns}, deadline={deadline_ns}",
                )
            )
        if deadline_ns != issued_ns + ttl_ns:
            violations.append(
                SptTxnViolation(
                    AND_SPT_MONOTONIC_ARITHMETIC_INVALID,
                    "/monotonic_deadline_ns",
                    f"monotonic_deadline_ns ({deadline_ns}) != issued_at_monotonic_ns + ttl_ns "
                    f"({issued_ns + ttl_ns})",
                )
            )

    # 3. Teto de delegação e coerência com parent_capability_id
    depth = payload.get("delegation_depth")
    max_depth = payload.get("max_delegation_depth")
    parent_cap = payload.get("parent_capability_id")
    capability_id = payload.get("capability_id")
    delegable = payload.get("delegable")
    if (
        isinstance(parent_cap, str)
        and isinstance(capability_id, str)
        and (
            parent_cap == capability_id
            or (bool(parent_cap.strip()) and parent_cap.strip() == capability_id.strip())
        )
    ):
        violations.append(
            SptTxnViolation(
                AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                "/parent_capability_id",
                "ciclo de auto-delegação proibido (ID-I03/AND-ID-I05): "
                "parent_capability_id não pode ser igual a capability_id",
            )
        )
    if delegable is True and _is_strict_int(max_depth) and max_depth == 0:
        violations.append(
            SptTxnViolation(
                AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                "/max_delegation_depth",
                "contradição de delegação proibida: delegable == true exige "
                "max_delegation_depth >= 1 (obtido 0)",
            )
        )
    if not (_is_strict_int(depth) and _is_strict_int(max_depth)):
        violations.append(
            SptTxnViolation(
                AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                "/delegation_depth",
                "delegation_depth e max_delegation_depth devem ser inteiros estritos",
            )
        )
    else:
        if depth < 0 or max_depth < 0 or depth > max_depth or max_depth > auth_max_depth:
            violations.append(
                SptTxnViolation(
                    AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                    "/delegation_depth",
                    f"delegation_depth ({depth}) viola max_delegation_depth ({max_depth}) "
                    f"ou teto canônico AOS-AUTH-001 ({auth_max_depth})",
                )
            )
        if depth == 0 and parent_cap is not None:
            violations.append(
                SptTxnViolation(
                    AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                    "/parent_capability_id",
                    "emissão raiz (delegation_depth == 0) deve possuir parent_capability_id == null",
                )
            )
        if depth >= 1 and not _is_non_empty_str(parent_cap):
            violations.append(
                SptTxnViolation(
                    AND_SPT_DELEGATION_DEPTH_EXCEEDED,
                    "/parent_capability_id",
                    "emissão delegada (delegation_depth >= 1) exige parent_capability_id não vazio",
                )
            )

    # 4. Corte PQC 2028-01-01 e integridade de pqc_transition_compliance
    binding_proof = payload.get("binding_proof")
    if isinstance(binding_proof, dict):
        compliance = binding_proof.get("pqc_transition_compliance")
        target_profile: str | None = None
        if isinstance(compliance, dict):
            if compliance.get("policy_id") != AOS_PQC_POLICY_ID:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        "/binding_proof/pqc_transition_compliance/policy_id",
                        f"policy_id PQC adulterado: {compliance.get('policy_id')!r}",
                    )
                )
            if compliance.get("policy_schema_id") != AOS_PQC_SCHEMA_ID:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        "/binding_proof/pqc_transition_compliance/policy_schema_id",
                        f"policy_schema_id PQC adulterado: {compliance.get('policy_schema_id')!r}",
                    )
                )
            if compliance.get("cutoff_date") != PQC_CUTOFF_DATE:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        "/binding_proof/pqc_transition_compliance/cutoff_date",
                        f"cutoff_date PQC adulterado: {compliance.get('cutoff_date')!r}",
                    )
                )
            if compliance.get("ed25519_deprecated_until") != PQC_ED25519_DEPRECATED_UNTIL:
                violations.append(
                    SptTxnViolation(
                        AND_SPT_AOS_REF_TAMPER,
                        "/binding_proof/pqc_transition_compliance/ed25519_deprecated_until",
                        "ed25519_deprecated_until adulterado: "
                        f"{compliance.get('ed25519_deprecated_until')!r}",
                    )
                )
            raw_profile = compliance.get("target_c14n_profile")
            if isinstance(raw_profile, str):
                target_profile = raw_profile

        if evaluation_date_obj is not None and evaluation_date_obj >= pqc_cutoff_obj:
            algorithm = binding_proof.get("algorithm")
            is_isolated_eddsa = algorithm in {"EdDSA", "Ed25519"} and (
                target_profile != "HYBRID_ED25519_ML_DSA_65"
            )
            if is_isolated_eddsa or target_profile == "ED25519":
                violations.append(
                    SptTxnViolation(
                        AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN,
                        "/binding_proof/algorithm",
                        f"assinatura EdDSA/Ed25519 isolada proibida em {evaluation_date_obj.isoformat()} "
                        f"(corte PQC {pqc_cutoff_obj.isoformat()}): exige ML-DSA-65 ou híbrido",
                    )
                )

    # 5. Rejeição fail-closed de arguments_digest degenerado (all-zero), nonce all-zero e
    #    contradição semântica decision == "ALLOW" com denial_reason não nulo
    arguments_digest = payload.get("arguments_digest")
    if (
        isinstance(arguments_digest, str)
        and arguments_digest.strip().lower() == f"sha256:{'0' * 64}"
    ):
        violations.append(
            SptTxnViolation(
                AND_SPT_SCHEMA_ERROR,
                "/arguments_digest",
                "arguments_digest degenerado (all-zero SHA-256) proibido (fail-closed)",
            )
        )

    nonce = payload.get("nonce")
    if isinstance(nonce, str):
        stripped_nonce = nonce.strip()
        if bool(stripped_nonce) and set(stripped_nonce) == {"0"}:
            violations.append(
                SptTxnViolation(
                    AND_SPT_SCHEMA_ERROR,
                    "/nonce",
                    "nonce degenerado composto exclusivamente por zeros proibido (fail-closed)",
                )
            )

    decision = payload.get("decision")
    denial_reason = payload.get("denial_reason")
    if decision == "ALLOW" and denial_reason is not None:
        violations.append(
            SptTxnViolation(
                AND_SPT_SCHEMA_ERROR,
                "/denial_reason",
                "contradição semântica proibida: decision == 'ALLOW' exige denial_reason == null",
            )
        )


def verify_payload_dict(
    payload: dict[str, Any],
    *,
    spt_schema: dict[str, Any],
    bridge_mapping: dict[str, Any],
    aos_auth_schema: dict[str, Any],
    aos_pqc_schema: dict[str, Any],
    aos_asfc_schema: dict[str, Any] | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
    evaluation_date: str | None = None,
    spt_schema_path: str = DEFAULT_SPT_SCHEMA_REL.as_posix(),
    spt_schema_sha256: str = "",
    bridge_mapping_path: str = DEFAULT_BRIDGE_MAPPING_REL.as_posix(),
    bridge_mapping_sha256: str = "",
    aos_auth_schema_path: str = DEFAULT_AOS_AUTH_SCHEMA_REL.as_posix(),
    aos_auth_schema_sha256: str = "",
    aos_pqc_schema_path: str = DEFAULT_AOS_PQC_SCHEMA_REL.as_posix(),
    aos_pqc_schema_sha256: str = "",
    mode: str = "payload",
) -> SptTxnVerificationResult:
    """Valida um payload SPT-Txn já decodificado contra schema, bridge e regras semânticas."""
    evaluation_date_obj = parse_iso_date(evaluation_date) if evaluation_date is not None else None

    violations, status_locks = _validate_spt_schema_and_aos_refs(
        spt_schema, aos_auth_schema, aos_pqc_schema
    )
    violations.extend(
        validate_bridge_parity(
            bridge_mapping,
            spt_schema,
            aos_auth_schema,
            aos_pqc_schema,
            aos_asfc_schema,
            repo_root=repo_root,
        )
    )

    # Guarda fail-closed de quebras de linha (\n/\r) antes e independentemente do Draft202012Validator
    _reject_newlines_in_payload_strings(payload, (), violations)

    if _HAS_JSONSCHEMA and Draft202012Validator is not None:
        validator = Draft202012Validator(spt_schema)
        for err in validator.iter_errors(payload):
            code = _classify_schema_validation_error(err)
            pointer = _format_json_pointer(list(err.absolute_path))
            violations.append(SptTxnViolation(code, pointer, err.message))

    _validate_payload_structural_fallback(payload, violations)

    raw_max_depth = aos_auth_schema.get("properties", {}).get("delegation_depth", {}).get("maximum")
    auth_max_depth = raw_max_depth if _is_strict_int(raw_max_depth) else 8

    raw_cutoff = aos_pqc_schema.get("x-aos-contract", {}).get("cutoff_date", PQC_CUTOFF_DATE)
    pqc_cutoff_obj = (
        parse_iso_date(raw_cutoff)
        if isinstance(raw_cutoff, str) and ISO_DATE_RE.fullmatch(raw_cutoff)
        else PQC_CUTOFF_DATE_OBJ
    )

    _validate_payload_semantics(
        payload,
        evaluation_date_obj=evaluation_date_obj,
        auth_max_depth=auth_max_depth,
        pqc_cutoff_obj=pqc_cutoff_obj,
        violations=violations,
    )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return SptTxnVerificationResult(
        mode=mode,
        passed=passed,
        status="VERIFIED_WITHIN_SCOPE" if passed else "REJECTED_FAIL_CLOSED",
        contract_id=CONTRACT_ID,
        spt_schema_path=spt_schema_path,
        spt_schema_sha256=spt_schema_sha256,
        bridge_mapping_path=bridge_mapping_path,
        bridge_mapping_sha256=bridge_mapping_sha256,
        aos_auth_schema_path=aos_auth_schema_path,
        aos_auth_schema_sha256=aos_auth_schema_sha256,
        aos_pqc_schema_path=aos_pqc_schema_path,
        aos_pqc_schema_sha256=aos_pqc_schema_sha256,
        evaluation_date=evaluation_date,
        pqc_cutoff_date=pqc_cutoff_obj.isoformat(),
        aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
        jsonschema_draft202012_active=_HAS_JSONSCHEMA,
        python_optimize=not __debug__,
        status_locks=status_locks,
        violations=sorted_violations,
    )


def verify_payload_file(
    payload_path: Path,
    *,
    evaluation_date: str | None = None,
    schema_path: Path | None = None,
    bridge_path: Path | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> SptTxnVerificationResult:
    """Valida arquivo JSON SPT-Txn em modo offline fail-closed."""
    spt_path, br_path, auth_path, pqc_path = _resolve_paths(
        schema_path=schema_path,
        bridge_path=bridge_path,
        repo_root=repo_root,
    )
    spt_schema, spt_sha = load_strict_json_file(spt_path)
    bridge_mapping, br_sha = load_strict_json_file(br_path)
    aos_auth_schema, auth_sha = load_strict_json_file(auth_path)
    aos_pqc_schema, pqc_sha = load_strict_json_file(pqc_path)
    aos_asfc_schema, _ = load_strict_json_file(repo_root / DEFAULT_AOS_ASFC_SCHEMA_REL)
    payload, _ = load_strict_json_file(payload_path)

    return verify_payload_dict(
        payload,
        spt_schema=spt_schema,
        bridge_mapping=bridge_mapping,
        aos_auth_schema=aos_auth_schema,
        aos_pqc_schema=aos_pqc_schema,
        aos_asfc_schema=aos_asfc_schema,
        repo_root=repo_root,
        evaluation_date=evaluation_date,
        spt_schema_path=spt_path.as_posix(),
        spt_schema_sha256=spt_sha,
        bridge_mapping_path=br_path.as_posix(),
        bridge_mapping_sha256=br_sha,
        aos_auth_schema_path=auth_path.as_posix(),
        aos_auth_schema_sha256=auth_sha,
        aos_pqc_schema_path=pqc_path.as_posix(),
        aos_pqc_schema_sha256=pqc_sha,
        mode="payload",
    )


def _sample_valid_spt_payload(
    *,
    algorithm: str = "EdDSA",
    with_pqc_compliance: bool = False,
) -> dict[str, Any]:
    """Constrói envelope determinístico válido conforme android17-spt-txn-issuance-v0.1."""
    imm_refs: dict[str, str] = {"auth": AOS_AUTH_SCHEMA_ID}
    binding_proof: dict[str, Any] = {
        "algorithm": algorithm,
        "key_id": "arkhe-p2-k1",
        "value": "cose-sign1-deterministic-self-test-signature",
    }
    if with_pqc_compliance:
        imm_refs["pqc_transition_policy"] = AOS_PQC_SCHEMA_ID
        binding_proof["pqc_transition_compliance"] = {
            "policy_id": AOS_PQC_POLICY_ID,
            "policy_schema_id": AOS_PQC_SCHEMA_ID,
            "cutoff_date": PQC_CUTOFF_DATE,
            "ed25519_deprecated_until": PQC_ED25519_DEPRECATED_UNTIL,
            "target_c14n_profile": "ML_DSA_65" if algorithm == "ML-DSA-65" else "ED25519",
        }
    return {
        "schema_version": SPT_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "immutable_contract_refs": imm_refs,
        "spt_txn_id": "spt-txn-0196f0a2-7c4d-7000-8000-000000000001",
        "representation_mode": "SIGNED_SELF_CONTAINED_WITH_SYNC_REVOCATION",
        "decision": "ALLOW",
        "denial_reason": None,
        "bound_principal_id": "arkhe:android17:u0:app10142",
        "capability_id": "cap-android17-net-egress-001",
        "issuer_id": "arkhe:p2:capability-authority:android17",
        "policy_version": "policy-android17-2026.01",
        "authority_scope": {
            "resource_scope": "service:arkhe.telemetry/readout",
            "permitted_actions": ["read_status", "emit_audit_event"],
            "scope_validation_profile_id": "aos-scope-profile-android17",
            "scope_validation_profile_version": "0.1.0",
        },
        "arguments_digest": f"sha256:{'a' * 64}",
        "nonce": "0123456789abcdef0123456789abcdef",
        "process_start_identity": {
            "pid": 4242,
            "start_time_ns": 1_000_000_000,
            "boot_id": "boot-00000000-0000-4000-8000-000000000001",
        },
        "issued_at_monotonic_ns": 10_000_000_000,
        "monotonic_deadline_ns": 10_060_000_000,
        "ttl_ns": 60_000_000,
        "max_uses": 1,
        "atomic_reservation_required": True,
        "delegable": False,
        "parent_capability_id": None,
        "delegation_depth": 0,
        "max_delegation_depth": 2,
        "revocation_binding": {
            "revocation_handle": "rev:android17:cap-android17-net-egress-001",
            "revocation_epoch": 1,
            "revocation_check_mode": "SYNCHRONOUS_AUTHORITATIVE",
            "cache_override_permitted": False,
            "fail_closed_result_code": "AUTHORIZATION_INDETERMINATE",
        },
        "approval_reference": None,
        "opaque_handle_ref": None,
        "binding_proof": binding_proof,
    }


def _evaluate_self_test_vector(
    *,
    name: str,
    expected_valid: bool,
    expected_codes: tuple[str, ...],
    observed_valid: bool,
    observed_codes: tuple[str, ...],
) -> SelfTestVectorResult:
    if expected_valid:
        vec_passed = observed_valid and len(observed_codes) == 0
        details = (
            "vetor válido aceito sem violações"
            if vec_passed
            else f"vetor válido rejeitado inesperadamente: {list(observed_codes)}"
        )
    else:
        missing = tuple(code for code in expected_codes if code not in observed_codes)
        vec_passed = (not observed_valid) and len(missing) == 0
        details = (
            f"rejeitado fail-closed com códigos {list(observed_codes)}"
            if vec_passed
            else f"falha ao rejeitar com códigos esperados {list(expected_codes)}; "
            f"observados={list(observed_codes)}"
        )
    return SelfTestVectorResult(
        name=name,
        expected_valid=expected_valid,
        passed=vec_passed,
        expected_codes=expected_codes,
        observed_codes=observed_codes,
        details=details,
    )


def run_self_test(
    *,
    schema_path: Path | None = None,
    bridge_path: Path | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> SptTxnVerificationResult:
    """Executa >= 10 vetores determinísticos offline (2 positivos pré/pós-corte + 16 negativos)."""
    spt_path, br_path, auth_path, pqc_path = _resolve_paths(
        schema_path=schema_path,
        bridge_path=bridge_path,
        repo_root=repo_root,
    )
    spt_schema, spt_sha = load_strict_json_file(spt_path)
    bridge_mapping, br_sha = load_strict_json_file(br_path)
    aos_auth_schema, auth_sha = load_strict_json_file(auth_path)
    aos_pqc_schema, pqc_sha = load_strict_json_file(pqc_path)
    aos_asfc_schema, _ = load_strict_json_file(repo_root / DEFAULT_AOS_ASFC_SCHEMA_REL)

    _, status_locks = _validate_spt_schema_and_aos_refs(spt_schema, aos_auth_schema, aos_pqc_schema)

    def _run_payload_case(
        payload: dict[str, Any],
        *,
        eval_date: str | None,
        bridge_override: dict[str, Any] | None = None,
    ) -> tuple[bool, tuple[str, ...]]:
        res = verify_payload_dict(
            payload,
            spt_schema=spt_schema,
            bridge_mapping=bridge_override if bridge_override is not None else bridge_mapping,
            aos_auth_schema=aos_auth_schema,
            aos_pqc_schema=aos_pqc_schema,
            aos_asfc_schema=aos_asfc_schema,
            repo_root=repo_root,
            evaluation_date=eval_date,
            spt_schema_path=spt_path.as_posix(),
            spt_schema_sha256=spt_sha,
            bridge_mapping_path=br_path.as_posix(),
            bridge_mapping_sha256=br_sha,
            aos_auth_schema_path=auth_path.as_posix(),
            aos_auth_schema_sha256=auth_sha,
            aos_pqc_schema_path=pqc_path.as_posix(),
            aos_pqc_schema_sha256=pqc_sha,
            mode="self_test",
        )
        codes = tuple(sorted({v.code for v in res.violations}))
        return res.passed, codes

    vectors: list[SelfTestVectorResult] = []

    # 1. Positivo pré-corte (2027-12-31, EdDSA)
    p1_ok, p1_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="EdDSA", with_pqc_compliance=False),
        eval_date="2027-12-31",
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="positive_pre_cutoff_eddsa_2027_12_31",
            expected_valid=True,
            expected_codes=(),
            observed_valid=p1_ok,
            observed_codes=p1_codes,
        )
    )

    # 2. Positivo pós-corte (2028-01-01, ML-DSA-65 + pqc_transition_compliance)
    p2_ok, p2_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True),
        eval_date="2028-01-01",
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="positive_post_cutoff_mldsa65_2028_01_01",
            expected_valid=True,
            expected_codes=(),
            observed_valid=p2_ok,
            observed_codes=p2_codes,
        )
    )

    # 3. Negativo 1: aritmética monotônica quebrada
    bad_mono = _sample_valid_spt_payload()
    bad_mono["monotonic_deadline_ns"] = bad_mono["issued_at_monotonic_ns"] + bad_mono["ttl_ns"] + 1
    n1_ok, n1_codes = _run_payload_case(bad_mono, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_monotonic_arithmetic_broken",
            expected_valid=False,
            expected_codes=(AND_SPT_MONOTONIC_ARITHMETIC_INVALID,),
            observed_valid=n1_ok,
            observed_codes=n1_codes,
        )
    )

    # 4. Negativo 2: delegation_depth > max_delegation_depth
    bad_deleg = _sample_valid_spt_payload()
    bad_deleg["delegable"] = True
    bad_deleg["delegation_depth"] = 3
    bad_deleg["max_delegation_depth"] = 2
    bad_deleg["parent_capability_id"] = "cap-parent-001"
    n2_ok, n2_codes = _run_payload_case(bad_deleg, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_delegation_depth_exceeds_max",
            expected_valid=False,
            expected_codes=(AND_SPT_DELEGATION_DEPTH_EXCEEDED,),
            observed_valid=n2_ok,
            observed_codes=n2_codes,
        )
    )

    # 5. Negativo 3: EdDSA isolado em 2028-01-01 (pós-corte PQC)
    bad_pqc_eddsa = _sample_valid_spt_payload(algorithm="EdDSA", with_pqc_compliance=False)
    n3_ok, n3_codes = _run_payload_case(bad_pqc_eddsa, eval_date="2028-01-01")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_pqc_post_cutoff_isolated_eddsa_2028_01_01",
            expected_valid=False,
            expected_codes=(AND_SPT_PQC_POST_CUTOFF_EDDSA_FORBIDDEN,),
            observed_valid=n3_ok,
            observed_codes=n3_codes,
        )
    )

    # 6. Negativo 4: cache_override_permitted=true
    bad_cache = _sample_valid_spt_payload()
    bad_cache["revocation_binding"]["cache_override_permitted"] = True
    n4_ok, n4_codes = _run_payload_case(bad_cache, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_cache_override_permitted_true",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n4_ok,
            observed_codes=n4_codes,
        )
    )

    # 7. Negativo 5: campo desconhecido na raiz
    bad_unknown = _sample_valid_spt_payload()
    bad_unknown["unexpected_extension"] = True
    n5_ok, n5_codes = _run_payload_case(bad_unknown, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_unknown_root_field",
            expected_valid=False,
            expected_codes=(AND_SPT_UNKNOWN_FIELD,),
            observed_valid=n5_ok,
            observed_codes=n5_codes,
        )
    )

    # 8. Negativo 6: chave JSON duplicada (parser JSON estrito)
    dup_json_raw = '{"ttl_ns": 60000000, "ttl_ns": 120000000}'
    try:
        loads_strict_json(dup_json_raw)
        n6_ok = True
        n6_codes: tuple[str, ...] = ()
    except SptTxnVerifierError as exc:
        n6_ok = False
        n6_codes = (exc.code,)
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_duplicate_json_key",
            expected_valid=False,
            expected_codes=(AND_SPT_JSON_PARSE_ERROR,),
            observed_valid=n6_ok,
            observed_codes=n6_codes,
        )
    )

    # 8b. Negativos F0.1: colisão NFC, overflow IEEE-754 (1e309) e surrogate UTF-8 (\ud800)
    f01_negative_cases: tuple[tuple[str, str], ...] = (
        ("negative_f01_nfc_key_collision", r'{"caf\u00e9": 1, "cafe\u0301": 2}'),
        ("negative_f01_ieee754_overflow", '{"ttl_ns": 1e309}'),
        ("negative_f01_utf8_surrogate", r'{"spt_txn_id": "\ud800"}'),
    )
    for f01_name, raw_payload in f01_negative_cases:
        try:
            loads_strict_json(raw_payload)
            f01_ok = True
            f01_codes: tuple[str, ...] = ()
        except SptTxnVerifierError as exc:
            f01_ok = False
            f01_codes = (exc.code,)
        vectors.append(
            _evaluate_self_test_vector(
                name=f01_name,
                expected_valid=False,
                expected_codes=(AND_SPT_JSON_PARSE_ERROR,),
                observed_valid=f01_ok,
                observed_codes=f01_codes,
            )
        )

    # 9. Negativo 7: tamper de referência AOS-PQC
    bad_aos_ref = _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True)
    bad_aos_ref["immutable_contract_refs"]["pqc_transition_policy"] = (
        "https://example.invalid/tampered-aos-pqc.schema.json"
    )
    n7_ok, n7_codes = _run_payload_case(bad_aos_ref, eval_date="2028-01-01")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_aos_pqc_ref_tamper",
            expected_valid=False,
            expected_codes=(AND_SPT_AOS_REF_TAMPER,),
            observed_valid=n7_ok,
            observed_codes=n7_codes,
        )
    )

    # 10. Negativo 8: opaque_handle_ref malformado
    bad_opaque = _sample_valid_spt_payload()
    bad_opaque["representation_mode"] = "OPAQUE_AUTHORITY_HANDLE"
    bad_opaque["opaque_handle_ref"] = "invalid-opaque-prefix:1234"
    bad_opaque["binding_proof"] = None
    n8_ok, n8_codes = _run_payload_case(bad_opaque, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_malformed_opaque_handle_ref",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n8_ok,
            observed_codes=n8_codes,
        )
    )

    # 11. Negativo 9: paridade quebrada no bridge mapping
    tampered_bridge = copy.deepcopy(bridge_mapping)
    tampered_bridge["aos_pqc_transition_policy_ref"]["spt_txn_schema_pqc_ref_aligned"] = False
    n9_ok, n9_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True),
        eval_date="2028-01-01",
        bridge_override=tampered_bridge,
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_bridge_parity_mismatch",
            expected_valid=False,
            expected_codes=(AND_SPT_BRIDGE_PARITY_MISMATCH,),
            observed_valid=n9_ok,
            observed_codes=n9_codes,
        )
    )

    # 12. Negativo 10: deriva/mutação na referência read-only ASFC-v0.1 do bridge mapping
    tampered_asfc_bridge = copy.deepcopy(bridge_mapping)
    tampered_asfc_bridge["aos_asfc_serialization_fencing_ref"]["canonical_asfc_schema_mutated"] = (
        True
    )
    n10_ok, n10_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True),
        eval_date="2028-01-01",
        bridge_override=tampered_asfc_bridge,
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_asfc_v01_bridge_ref_drift",
            expected_valid=False,
            expected_codes=(AND_SPT_BRIDGE_PARITY_MISMATCH,),
            observed_valid=n10_ok,
            observed_codes=n10_codes,
        )
    )

    # 12b. Negativo 10b: duplicação SSOT (coexistência de asfc_v01_ref com aos_asfc_serialization_fencing_ref)
    duplicated_asfc_bridge = copy.deepcopy(bridge_mapping)
    duplicated_asfc_bridge["asfc_v01_ref"] = copy.deepcopy(
        bridge_mapping["aos_asfc_serialization_fencing_ref"]
    )
    n10b_ok, n10b_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True),
        eval_date="2028-01-01",
        bridge_override=duplicated_asfc_bridge,
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_asfc_v01_duplicate_key_coexistence",
            expected_valid=False,
            expected_codes=(AND_SPT_BRIDGE_PARITY_MISMATCH,),
            observed_valid=n10b_ok,
            observed_codes=n10b_codes,
        )
    )

    # 12c. Negativo 10c: deriva literal de epistemic_locks.IMPLEMENTATION em aos_asfc_serialization_fencing_ref
    drifted_asfc_lock_bridge = copy.deepcopy(bridge_mapping)
    drifted_asfc_lock_bridge["aos_asfc_serialization_fencing_ref"]["epistemic_locks"][
        "IMPLEMENTATION"
    ] = "IMPLEMENTATION_NOT_AUTHORIZED"
    n10c_ok, n10c_codes = _run_payload_case(
        _sample_valid_spt_payload(algorithm="ML-DSA-65", with_pqc_compliance=True),
        eval_date="2028-01-01",
        bridge_override=drifted_asfc_lock_bridge,
    )
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_asfc_v01_epistemic_lock_drift",
            expected_valid=False,
            expected_codes=(AND_SPT_BRIDGE_PARITY_MISMATCH,),
            observed_valid=n10c_ok,
            observed_codes=n10c_codes,
        )
    )

    # 13. Negativo 11: arguments_digest degenerado (all-zero SHA-256)
    bad_zero_digest = _sample_valid_spt_payload()
    bad_zero_digest["arguments_digest"] = f"sha256:{'0' * 64}"
    n11_ok, n11_codes = _run_payload_case(bad_zero_digest, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_degenerate_all_zero_arguments_digest",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n11_ok,
            observed_codes=n11_codes,
        )
    )

    # 14. Negativo 12: nonce degenerado composto exclusivamente por zeros
    bad_zero_nonce = _sample_valid_spt_payload()
    bad_zero_nonce["nonce"] = "0" * 32
    n12_ok, n12_codes = _run_payload_case(bad_zero_nonce, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_degenerate_all_zero_nonce",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n12_ok,
            observed_codes=n12_codes,
        )
    )

    # 15. Negativo 13: contradição decision=ALLOW com denial_reason não nulo
    bad_allow_denial = _sample_valid_spt_payload()
    bad_allow_denial["decision"] = "ALLOW"
    bad_allow_denial["denial_reason"] = "DENIED_BY_POLICY"
    n13_ok, n13_codes = _run_payload_case(bad_allow_denial, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_allow_with_non_null_denial_reason",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n13_ok,
            observed_codes=n13_codes,
        )
    )

    # 16. Negativo 14: arguments_digest com quebra de linha final (\n)
    bad_nl_digest = _sample_valid_spt_payload()
    bad_nl_digest["arguments_digest"] = f"sha256:{'a' * 64}\n"
    n14_ok, n14_codes = _run_payload_case(bad_nl_digest, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_trailing_newline_arguments_digest",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n14_ok,
            observed_codes=n14_codes,
        )
    )

    # 17. Negativo 15: arguments_digest all-zero com quebra de linha final (\n)
    bad_zero_nl_digest = _sample_valid_spt_payload()
    bad_zero_nl_digest["arguments_digest"] = f"sha256:{'0' * 64}\n"
    n15_ok, n15_codes = _run_payload_case(bad_zero_nl_digest, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_trailing_newline_all_zero_arguments_digest",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n15_ok,
            observed_codes=n15_codes,
        )
    )

    # 18. Negativo 16: nonce com quebra de linha final (\n)
    bad_nl_nonce = _sample_valid_spt_payload()
    bad_nl_nonce["nonce"] = "0123456789abcdef0123456789abcdef\n"
    n16_ok, n16_codes = _run_payload_case(bad_nl_nonce, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_trailing_newline_nonce",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n16_ok,
            observed_codes=n16_codes,
        )
    )

    # 19. Negativo 17: nonce all-zero com quebra de linha final (\n)
    bad_zero_nl_nonce = _sample_valid_spt_payload()
    bad_zero_nl_nonce["nonce"] = ("0" * 32) + "\n"
    n17_ok, n17_codes = _run_payload_case(bad_zero_nl_nonce, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_trailing_newline_all_zero_nonce",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n17_ok,
            observed_codes=n17_codes,
        )
    )

    # 20. Negativo 18: '\r' / '\n' em campo escalar textual
    bad_scalar_crlf = _sample_valid_spt_payload()
    bad_scalar_crlf["spt_txn_id"] = "spt-txn-0196f0a2-7c4d-7000-8000-000000000001\r\n"
    n18_ok, n18_codes = _run_payload_case(bad_scalar_crlf, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_crlf_in_textual_scalar_field",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n18_ok,
            observed_codes=n18_codes,
        )
    )

    # 21. Negativo 19: ciclo de auto-delegação (parent_capability_id == capability_id)
    bad_self_deleg = _sample_valid_spt_payload()
    bad_self_deleg["delegable"] = True
    bad_self_deleg["delegation_depth"] = 1
    bad_self_deleg["max_delegation_depth"] = 2
    bad_self_deleg["parent_capability_id"] = bad_self_deleg["capability_id"]
    n19_ok, n19_codes = _run_payload_case(bad_self_deleg, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_self_delegation_cycle",
            expected_valid=False,
            expected_codes=(AND_SPT_DELEGATION_DEPTH_EXCEEDED,),
            observed_valid=n19_ok,
            observed_codes=n19_codes,
        )
    )

    # 22. Negativo 20: contradição delegable=True com max_delegation_depth=0
    bad_deleg_zero = _sample_valid_spt_payload()
    bad_deleg_zero["delegable"] = True
    bad_deleg_zero["delegation_depth"] = 0
    bad_deleg_zero["max_delegation_depth"] = 0
    bad_deleg_zero["parent_capability_id"] = None
    n20_ok, n20_codes = _run_payload_case(bad_deleg_zero, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_delegable_with_zero_max_depth",
            expected_valid=False,
            expected_codes=(AND_SPT_DELEGATION_DEPTH_EXCEEDED,),
            observed_valid=n20_ok,
            observed_codes=n20_codes,
        )
    )

    # 23. Negativo 21: caractere de controle C0 (\x00 / \x1b) em campo escalar textual
    bad_c0_scalar = _sample_valid_spt_payload()
    bad_c0_scalar["capability_id"] = "cap-android17-net-egress-001\x00"
    n21_ok, n21_codes = _run_payload_case(bad_c0_scalar, eval_date="2027-12-31")
    vectors.append(
        _evaluate_self_test_vector(
            name="negative_c0_control_char_in_scalar",
            expected_valid=False,
            expected_codes=(AND_SPT_SCHEMA_ERROR,),
            observed_valid=n21_ok,
            observed_codes=n21_codes,
        )
    )
    self_test_violations: list[SptTxnViolation] = []
    for vec in vectors:
        if not vec.passed:
            self_test_violations.append(
                SptTxnViolation(
                    AND_SPT_SELF_TEST_FAILED,
                    f"/self_test/{vec.name}",
                    vec.details,
                )
            )

    sorted_violations = _dedupe_and_sort_violations(self_test_violations)
    passed = len(sorted_violations) == 0 and all(vec.passed for vec in vectors)
    return SptTxnVerificationResult(
        mode="self_test",
        passed=passed,
        status="SELF_TEST_PASSED" if passed else "REJECTED_FAIL_CLOSED",
        contract_id=CONTRACT_ID,
        spt_schema_path=spt_path.as_posix(),
        spt_schema_sha256=spt_sha,
        bridge_mapping_path=br_path.as_posix(),
        bridge_mapping_sha256=br_sha,
        aos_auth_schema_path=auth_path.as_posix(),
        aos_auth_schema_sha256=auth_sha,
        aos_pqc_schema_path=pqc_path.as_posix(),
        aos_pqc_schema_sha256=pqc_sha,
        evaluation_date=None,
        pqc_cutoff_date=PQC_CUTOFF_DATE,
        aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
        jsonschema_draft202012_active=_HAS_JSONSCHEMA,
        python_optimize=not __debug__,
        status_locks=status_locks,
        violations=sorted_violations,
        self_test_vectors=tuple(vectors),
    )


def build_arg_parser() -> argparse.ArgumentParser:
    """Declara o contrato CLI fechado do verificador SPT-Txn e ponte AOS."""
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para android17-spt-txn-issuance-v0.1.schema.json "
            "e android17-aos-bridge-mapping-v0.1.json (compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--payload",
        type=Path,
        default=None,
        help="Caminho para o arquivo JSON de emissão SPT-Txn Android 17 a validar.",
    )
    parser.add_argument(
        "--evaluation-date",
        type=str,
        default=None,
        metavar="YYYY-MM-DD",
        help=(
            "Data UTC (YYYY-MM-DD) de avaliação frente ao corte PQC 2028-01-01 "
            "(rejeita EdDSA/Ed25519 isolado a partir de 2028-01-01)."
        ),
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline com >= 10 vetores (positivos pré/pós-corte "
            "e negativos cobrindo aritmética monotônica, delegação, corte PQC e paridade AOS)."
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
            "Caminho opcional para android17-spt-txn-issuance-v0.1.schema.json "
            "(padrão: docs/contracts/android17-spt-txn-issuance-v0.1.schema.json)."
        ),
    )
    parser.add_argument(
        "--bridge",
        type=Path,
        default=None,
        help=(
            "Caminho opcional para android17-aos-bridge-mapping-v0.1.json "
            "(padrão: docs/contracts/android17-aos-bridge-mapping-v0.1.json)."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os.",
    )
    return parser


def format_result_json(result: SptTxnVerificationResult) -> str:
    """Serializa o resultado de verificação em JSON determinístico com chaves ordenadas."""
    return json.dumps(result.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada CLI do verificador offline fail-closed."""
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    mode = "self_test" if args.self_test else "payload"
    spt_path, br_path, auth_path, pqc_path = _resolve_paths(
        schema_path=args.schema,
        bridge_path=args.bridge,
        repo_root=args.repo_root,
    )

    try:
        if args.self_test and args.payload is not None:
            raise SptTxnVerifierError(
                AND_SPT_CLI_USAGE_ERROR,
                "--self-test não pode ser combinado com --payload",
            )
        if not args.self_test and args.payload is None:
            raise SptTxnVerifierError(
                AND_SPT_CLI_USAGE_ERROR,
                "informe --payload <caminho> ou utilize --self-test",
            )
        if args.self_test:
            result = run_self_test(
                schema_path=args.schema,
                bridge_path=args.bridge,
                repo_root=args.repo_root,
            )
        else:
            result = verify_payload_file(
                args.payload,
                evaluation_date=args.evaluation_date,
                schema_path=args.schema,
                bridge_path=args.bridge,
                repo_root=args.repo_root,
            )
    except SptTxnVerifierError as exc:
        error_result = SptTxnVerificationResult(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            contract_id=CONTRACT_ID,
            spt_schema_path=spt_path.as_posix(),
            spt_schema_sha256="",
            bridge_mapping_path=br_path.as_posix(),
            bridge_mapping_sha256="",
            aos_auth_schema_path=auth_path.as_posix(),
            aos_auth_schema_sha256="",
            aos_pqc_schema_path=pqc_path.as_posix(),
            aos_pqc_schema_sha256="",
            evaluation_date=args.evaluation_date,
            pqc_cutoff_date=PQC_CUTOFF_DATE,
            aos_reference_policy=AOS_READ_ONLY_MUTATION_POLICY,
            jsonschema_draft202012_active=_HAS_JSONSCHEMA,
            python_optimize=not __debug__,
            status_locks=EXPECTED_STATUS_LOCKS,
            violations=(SptTxnViolation(exc.code, "/", exc.message),),
        )
        if args.as_json:
            print(format_result_json(error_result))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc.message}", file=sys.stderr)
        return 1

    if args.as_json:
        print(format_result_json(result))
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
