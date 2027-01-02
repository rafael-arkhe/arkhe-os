#!/usr/bin/env python3
"""Verificador CLI determinístico offline da política `AOS-PQC-TRANSITION-POLICY-v0.1`.

Valida em modo fail-closed (compatível com `python3 -O`, sem uso de `assert`):
1. Fechamento estrutural Draft 2020-12 e travas epistêmicas `x-aos-contract` de
   `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, `SPECIFIED_DRAFT`,
   `IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED` / `FREEZE_NOT_AUTHORIZED`).
2. Paridade exata de perfis criptográficos com `docs/contracts/AOS-JSON-C14N-1-PROFILE.json`
   (`ED25519`, `HYBRID_ED25519_ML_DSA_65`, `ML_DSA_65`, proibição de aliases,
   `BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED` e preservação das travas epistêmicas).
3. Integridade normativa e epistêmica de `docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md`
   sem mutar nenhum contrato ou vetor do Gate `G0`.
4. Avaliação semântica fail-closed de registros `signature_evaluation` frente ao corte
   `2028-01-01` (`ED25519_SIGN_DISALLOWED_POST_2028`,
   `ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE`,
   `ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID`, `PROFILE_PARITY_DRIFT`,
   `EPISTEMIC_PROMOTION_FORBIDDEN`, `UNKNOWN_FIELD_REJECTED`).
"""

from __future__ import annotations

import argparse
import copy
import datetime
import hashlib
import json
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

try:
    from _strict_json_f01 import StrictJsonF01Error, loads_strict_json_f01
except ModuleNotFoundError:  # pragma: no cover
    from scripts._strict_json_f01 import StrictJsonF01Error, loads_strict_json_f01

CONTRACT_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
POLICY_VERSION = "0.1.0-draft"
ENVELOPE_SCHEMA_VERSION = "aos.pqc.transition.policy.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.pqc.transition.policy.verifier_report.v0.1"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
DEFAULT_C14N_PROFILE_REL = Path("docs/contracts/AOS-JSON-C14N-1-PROFILE.json")
DEFAULT_DOC_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.md")
DEFAULT_HOMOLOGATION_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")
DEFAULT_EVIDENCE_SCHEMA_REL = Path("docs/contracts/AOS-EVIDENCE-001.schema.json")
DEFAULT_WSS_CONTRACT_DOC_REL = Path("docs/contracts/ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md")
DEFAULT_WSS_CONFORMANCE_DOC_REL = Path("docs/contracts/AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md")
DEFAULT_ASI_CONFORMANCE_SCHEMA_REL = Path(
    "docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json"
)
DEFAULT_ERSC_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json"
)
ERSC_CONTRACT_ID = "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1"
PQC_POLICY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
_UNSET: Any = object()

PQC_POLICY_CROSS_REF_KEY = "pqc_transition_policy"
PQC_POLICY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
ASI_READONLY_REFS_KEY = "read_only_contract_references"
ASI_PQC_SSOT_KEY = "aos_pqc_transition_policy_v0_1"
ASI_FORBIDDEN_DUPLICATE_PQC_KEYS: tuple[str, ...] = (
    "pqc_transition_policy",
    "pqc_transition_policy_ref",
    "pqc_transition_policy_schema_id",
    "pqc_cutoff_date",
    "pqc_signature_profiles",
    "pqc_post_cutoff_target_profiles",
)

CUTOFF_DATE = "2028-01-01"
ED25519_DEPRECATED_UNTIL = "2027-12-31"
HYBRID_ACCEPTANCE_POLICY = "BOTH_SIGNATURES_REQUIRED_FAIL_CLOSED"

# Códigos canônicos de erro e rejeição fail-closed.
CODE_ED25519_SIGN_DISALLOWED_POST_2028 = "ED25519_SIGN_DISALLOWED_POST_2028"
CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE = "ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE"
CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID = "ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID"
CODE_PROFILE_PARITY_DRIFT = "PROFILE_PARITY_DRIFT"
CODE_EPISTEMIC_PROMOTION_FORBIDDEN = "EPISTEMIC_PROMOTION_FORBIDDEN"
CODE_UNKNOWN_FIELD_REJECTED = "UNKNOWN_FIELD_REJECTED"
CODE_SCHEMA_VALIDATION_FAILED = "SCHEMA_VALIDATION_FAILED"
CODE_DOC_VALIDATION_FAILED = "DOC_VALIDATION_FAILED"
CODE_INVALID_ISO_DATE = "INVALID_ISO_DATE"
CODE_INVALID_VERDICT_TRANSITION = "INVALID_VERDICT_TRANSITION"
CODE_CLI_ARGUMENT_CONFLICT = "CLI_ARGUMENT_CONFLICT"
CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING = "IMPACTED_CONTRACT_CROSS_REF_MISSING"

CANONICAL_REJECTION_CODES: frozenset[str] = frozenset(
    {
        CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        CODE_UNKNOWN_FIELD_REJECTED,
    }
)

CANONICAL_ERROR_CODES: frozenset[str] = frozenset(
    {
        CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        CODE_PROFILE_PARITY_DRIFT,
        CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
        CODE_UNKNOWN_FIELD_REJECTED,
        CODE_SCHEMA_VALIDATION_FAILED,
        CODE_DOC_VALIDATION_FAILED,
        CODE_INVALID_ISO_DATE,
        CODE_INVALID_VERDICT_TRANSITION,
        CODE_CLI_ARGUMENT_CONFLICT,
        CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
    }
)

EXPECTED_CLOSED_SIGNATURE_PROFILES: frozenset[str] = frozenset(
    {
        "ED25519",
        "HYBRID_ED25519_ML_DSA_65",
        "ML_DSA_65",
    }
)

EXPECTED_X_AOS_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
}

EXPECTED_X_AOS_SCALARS: dict[str, str] = {
    "contract_id": CONTRACT_ID,
    "version": POLICY_VERSION,
    "substrate": CANONICAL_SUBSTRATE,
    "cutoff_date": CUTOFF_DATE,
    "ed25519_deprecated_until": ED25519_DEPRECATED_UNTIL,
    "ed25519_sign_disallowed_from": CUTOFF_DATE,
    "ed25519_post_cutoff_verify_mode": "legacy-use",
    "ed25519_post_cutoff_verify_requirement": "legacy-provenance",
}

EXPECTED_X_AOS_LISTS: dict[str, tuple[str, ...]] = {
    "target_profiles": ("Ed25519 + ML-DSA-65", "ML-DSA-65"),
    "c14n_target_profile_ids": ("HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"),
    "related_contracts": (
        "AOS-AUTH-001",
        "AOS-EVIDENCE-001",
        "AOS-JSON-C14N-1",
        "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1",
        "AOS-ASI-CONTROL-CONFORMANCE-v0.1",
        ERSC_CONTRACT_ID,
    ),
}

REQUIRED_DOC_EPISTEMIC_LOCKS: tuple[str, ...] = (
    "SPECIFIED_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "FREEZE_NOT_AUTHORIZED",
)

REQUIRED_DOC_MARKERS: tuple[str, ...] = (
    "AOS-PQC-TRANSITION-POLICY-v0.1",
    "NIST Catalog v0.1.0",
    "ARKHE-OS / LINUX-KERNEL-SUBSTRATE",
    "Ed25519",
    "edwards25519",
    "2027-12-31",
    "2028-01-01",
    "2028-01-01T00:00:00Z",
    "deprecated",
    "disallowed",
    "legacy-use",
    "legacy-provenance",
    "ML-DSA-65",
    "FIPS 204",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
    "AOS-JSON-C14N-1-PROFILE.json",
    "C14N-T20",
    "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
)

REQUIRED_IMPACTED_CONTRACTS: tuple[str, ...] = (
    "AOS-AUTH-001",
    "AOS-EVIDENCE-001",
    "AOS-HOMOLOGATION-PACKAGE-v0.1",
    "ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1",
    "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1",
    "AOS-ASI-CONTROL-CONFORMANCE-v0.1",
    ERSC_CONTRACT_ID,
)

TERMINOLOGY_NEGATION_MARKERS: tuple[str, ...] = (
    "não será chamado",
    "não é",
    "não existe",
    "proibido",
    "não deve",
    "vedado",
    "não chamar",
)

EPISTEMIC_PROHIBITION_MARKERS: tuple[str, ...] = (
    "não pode",
    "proibid",
    "sem referência",
    "sem relatório",
    "não declara",
    "nunca",
    "vedad",
)

FORBIDDEN_EPISTEMIC_PROMOTIONS: tuple[str, ...] = (
    "VERIFIED_IN_SCOPE",
    "IMPLEMENTATION_AUTHORIZED",
    "FREEZE_AUTHORIZED",
)

ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")
SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
WSS_PQC_POLICY_BINDING_RE = re.compile(
    r'pqc_transition_policy[\s`*":=]+AOS-PQC-TRANSITION-POLICY-v0\.1'
)


class PqcPolicyVerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura, CLI ou estrutura."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística registrada pelo verificador."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class VerificationReport:
    """Resumo JSON determinístico emitido pelo verificador offline."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    schema_sha256: str
    c14n_profile_path: str
    c14n_profile_sha256: str
    doc_path: str
    doc_sha256: str
    violations: tuple[Violation, ...]
    evaluation_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "c14n_profile_path": self.c14n_profile_path,
            "c14n_profile_sha256": self.c14n_profile_sha256,
            "contract_id": CONTRACT_ID,
            "cutoff_date": CUTOFF_DATE,
            "doc_path": self.doc_path,
            "doc_sha256": self.doc_sha256,
            "epistemic_locks": {
                "epistemic_status": "SPECIFIED_DRAFT",
                "freeze": "NOT_AUTHORIZED",
                "implementation": "NOT_AUTHORIZED",
            },
            "mode": self.mode,
            "passed": self.passed,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.evaluation_summary is not None:
            payload["evaluation_summary"] = self.evaluation_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _dedupe_and_sort_violations(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    seen: set[tuple[str, str]] = set()
    unique: list[Violation] = []
    for item in violations:
        key = (item.code, item.message)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda v: (v.code, v.message))
    return tuple(unique)


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return (
        isinstance(value, str)
        and not _contains_control_chars(value)
        and bool(SHA256_PREFIXED_RE.fullmatch(value))
    )


def _is_valid_iso_date(value: Any) -> bool:
    if (
        not isinstance(value, str)
        or _contains_control_chars(value)
        or not ISO_DATE_RE.fullmatch(value)
    ):
        return False
    try:
        datetime.date.fromisoformat(value)
    except ValueError:
        return False
    return True


def _is_single_line_non_empty_str(value: Any) -> bool:
    return (
        isinstance(value, str) and bool(value.strip()) and "\n" not in value and "\r" not in value
    )


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return (
        isinstance(value, str)
        and "\n" not in value
        and "\r" not in value
        and bool(SHA256_PREFIXED_RE.fullmatch(value))
    )


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito conforme AACA/F0.1 via helper SSOT."""
    try:
        return loads_strict_json_f01(raw)
    except StrictJsonF01Error as exc:
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            exc.message,
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise PqcPolicyVerifierError(
            CODE_SCHEMA_VALIDATION_FAILED,
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def load_text_file(path: Path) -> tuple[str, str]:
    """Lê arquivo texto UTF-8 sem BOM e retorna `(conteúdo, sha256:<hex>)`."""
    if not path.is_file():
        raise PqcPolicyVerifierError(
            CODE_DOC_VALIDATION_FAILED,
            f"documento normativo obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PqcPolicyVerifierError(
            CODE_DOC_VALIDATION_FAILED,
            f"falha ao ler documento {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise PqcPolicyVerifierError(
            CODE_DOC_VALIDATION_FAILED,
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PqcPolicyVerifierError(
            CODE_DOC_VALIDATION_FAILED,
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    return raw_text, digest


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[Violation],
) -> None:
    if isinstance(node, dict):
        node_type = node.get("type")
        is_object_node = node_type == "object" or (
            isinstance(node_type, list) and "object" in node_type
        )
        if is_object_node and node.get("additionalProperties") is not False:
            violations.append(
                Violation(
                    CODE_UNKNOWN_FIELD_REJECTED,
                    f"nó de objeto sem additionalProperties: false em {pointer}",
                )
            )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            _check_all_object_nodes_closed(value, f"{pointer}/{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}[{idx}]", violations)


def validate_schema_contract(schema: dict[str, Any]) -> tuple[Violation, ...]:
    """Valida o fechamento Draft 2020-12 e as travas `x-aos-contract` do schema."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                CODE_SCHEMA_VALIDATION_FAILED,
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation(
                CODE_SCHEMA_VALIDATION_FAILED,
                f"schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_all_object_nodes_closed(schema, "#", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                "bloco obrigatório x-aos-contract ausente ou inválido no schema",
            )
        )
        return _dedupe_and_sort_violations(violations)

    for key, expected in EXPECTED_X_AOS_EPISTEMIC_LOCKS.items():
        actual = meta.get(key)
        if actual != expected:
            violations.append(
                Violation(
                    CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                    f"trava epistêmica violada em x-aos-contract.{key}: "
                    f"esperado {expected!r}, obtido {actual!r}",
                )
            )

    for key, expected in EXPECTED_X_AOS_SCALARS.items():
        actual = meta.get(key)
        if actual != expected:
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    f"metadado x-aos-contract.{key} divergente: "
                    f"esperado {expected!r}, obtido {actual!r}",
                )
            )

    for key, expected_items in EXPECTED_X_AOS_LISTS.items():
        actual_list = meta.get(key)
        if not isinstance(actual_list, list) or tuple(actual_list) != expected_items:
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    f"lista x-aos-contract.{key} divergente: "
                    f"esperado {list(expected_items)!r}, obtido {actual_list!r}",
                )
            )

    return _dedupe_and_sort_violations(violations)


def validate_c14n_profile_parity(
    schema: dict[str, Any],
    c14n_profile: dict[str, Any],
) -> tuple[Violation, ...]:
    """Valida paridade estrita entre o schema da política PQC e `AOS-JSON-C14N-1-PROFILE.json`."""
    violations: list[Violation] = []

    sig_profiles = c14n_profile.get("signature_profiles")
    if not isinstance(sig_profiles, dict):
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "bloco signature_profiles ausente ou inválido em AOS-JSON-C14N-1-PROFILE.json",
            )
        )
        return _dedupe_and_sort_violations(violations)

    c14n_closed_enum = sig_profiles.get("closed_enum")
    if not isinstance(c14n_closed_enum, list) or not all(
        isinstance(item, str) for item in c14n_closed_enum
    ):
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "signature_profiles.closed_enum ausente ou inválido em AOS-JSON-C14N-1-PROFILE.json",
            )
        )
        c14n_set: set[str] = set()
    else:
        c14n_set = set(c14n_closed_enum)
        if len(c14n_set) != len(c14n_closed_enum):
            violations.append(
                Violation(
                    CODE_PROFILE_PARITY_DRIFT,
                    "duplicata detectada em signature_profiles.closed_enum de AOS-JSON-C14N-1-PROFILE.json",
                )
            )

    schema_props = schema.get("properties")
    eval_props = (
        schema_props.get("signature_evaluation", {}).get("properties", {})
        if isinstance(schema_props, dict)
        else {}
    )
    policy_enum = (
        eval_props.get("signature_profile", {}).get("enum")
        if isinstance(eval_props, dict)
        else None
    )
    if not isinstance(policy_enum, list) or not all(isinstance(item, str) for item in policy_enum):
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "signature_evaluation.signature_profile.enum ausente ou inválido no schema PQC",
            )
        )
        policy_set: set[str] = set()
    else:
        policy_set = set(policy_enum)

    if policy_set != c14n_set:
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                f"deriva de enum entre schema PQC ({sorted(policy_set)}) e "
                f"AOS-JSON-C14N-1-PROFILE.json ({sorted(c14n_set)})",
            )
        )

    if policy_set != set(EXPECTED_CLOSED_SIGNATURE_PROFILES):
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                f"enum fechado do schema PQC ({sorted(policy_set)}) diverge do "
                f"catálogo canônico ({sorted(EXPECTED_CLOSED_SIGNATURE_PROFILES)})",
            )
        )

    if sig_profiles.get("aliases_forbidden") is not True:
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "AOS-JSON-C14N-1-PROFILE.json deve fixar signature_profiles.aliases_forbidden = true",
            )
        )

    if sig_profiles.get("case_sensitive") is not True:
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "AOS-JSON-C14N-1-PROFILE.json deve fixar signature_profiles.case_sensitive = true",
            )
        )

    profiles_map = sig_profiles.get("profiles")
    if not isinstance(profiles_map, dict):
        violations.append(
            Violation(
                CODE_PROFILE_PARITY_DRIFT,
                "signature_profiles.profiles ausente ou inválido em AOS-JSON-C14N-1-PROFILE.json",
            )
        )
    else:
        for req_profile in EXPECTED_CLOSED_SIGNATURE_PROFILES:
            if req_profile not in profiles_map:
                violations.append(
                    Violation(
                        CODE_PROFILE_PARITY_DRIFT,
                        f"perfil obrigatório {req_profile!r} ausente em signature_profiles.profiles",
                    )
                )
        hybrid_profile = profiles_map.get("HYBRID_ED25519_ML_DSA_65")
        if (
            not isinstance(hybrid_profile, dict)
            or hybrid_profile.get("acceptance_policy") != HYBRID_ACCEPTANCE_POLICY
        ):
            violations.append(
                Violation(
                    CODE_PROFILE_PARITY_DRIFT,
                    "política de aceitação do perfil HYBRID_ED25519_ML_DSA_65 em "
                    f"AOS-JSON-C14N-1-PROFILE.json deve ser {HYBRID_ACCEPTANCE_POLICY!r}",
                )
            )

    epistemic_state = c14n_profile.get("epistemic_state")
    if not isinstance(epistemic_state, dict):
        violations.append(
            Violation(
                CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                "bloco epistemic_state ausente em AOS-JSON-C14N-1-PROFILE.json",
            )
        )
    else:
        for lock_key in ("implementation", "freeze"):
            actual_lock = epistemic_state.get(lock_key)
            if actual_lock != "NOT_AUTHORIZED":
                violations.append(
                    Violation(
                        CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                        f"trava epistêmica violada em AOS-JSON-C14N-1-PROFILE.json "
                        f"epistemic_state.{lock_key}: esperado 'NOT_AUTHORIZED', "
                        f"obtido {actual_lock!r}",
                    )
                )

    return _dedupe_and_sort_violations(violations)


def validate_normative_document(content: str) -> tuple[Violation, ...]:
    """Valida as travas epistêmicas e marcadores obrigatórios do documento normativo."""
    violations: list[Violation] = []

    for lock in REQUIRED_DOC_EPISTEMIC_LOCKS:
        if lock not in content:
            violations.append(
                Violation(
                    CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                    f"trava epistêmica obrigatória ausente no documento normativo: {lock!r}",
                )
            )

    for marker in REQUIRED_DOC_MARKERS:
        if marker not in content:
            violations.append(
                Violation(
                    CODE_DOC_VALIDATION_FAILED,
                    f"marcador normativo obrigatório ausente no documento: {marker!r}",
                )
            )

    for impacted in REQUIRED_IMPACTED_CONTRACTS:
        if impacted not in content:
            violations.append(
                Violation(
                    CODE_DOC_VALIDATION_FAILED,
                    f"mapeamento aditivo obrigatório ausente para contrato {impacted!r}",
                )
            )

    for line_no, line in enumerate(content.splitlines(), start=1):
        lower = line.lower()
        if ("kernel arkhe" in lower or "arkhe kernel" in lower) and not any(
            neg in lower for neg in TERMINOLOGY_NEGATION_MARKERS
        ):
            violations.append(
                Violation(
                    CODE_DOC_VALIDATION_FAILED,
                    f"violação §2.4 na linha {line_no}: denominação proibida sem negação explícita",
                )
            )

        if any(token in line for token in FORBIDDEN_EPISTEMIC_PROMOTIONS) and not any(
            marker in lower for marker in EPISTEMIC_PROHIBITION_MARKERS
        ):
            violations.append(
                Violation(
                    CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
                    f"violação AOS-I20 na linha {line_no}: promoção epistêmica proibida sem negação explícita",
                )
            )

    return _dedupe_and_sort_violations(violations)


def _resolve_impacted_contract_paths(
    homologation_schema_path: Path | None,
    evidence_schema_path: Path | None,
    wss_contract_doc_path: Path | None,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> tuple[Path, Path, Path, Path, Path, Path]:
    repo_root = Path(__file__).resolve().parents[1]
    return (
        homologation_schema_path
        if homologation_schema_path is not None
        else (repo_root / DEFAULT_HOMOLOGATION_SCHEMA_REL),
        evidence_schema_path
        if evidence_schema_path is not None
        else (repo_root / DEFAULT_EVIDENCE_SCHEMA_REL),
        wss_contract_doc_path
        if wss_contract_doc_path is not None
        else (repo_root / DEFAULT_WSS_CONTRACT_DOC_REL),
        wss_conformance_doc_path
        if wss_conformance_doc_path is not None
        else (repo_root / DEFAULT_WSS_CONFORMANCE_DOC_REL),
        asi_conformance_schema_path
        if asi_conformance_schema_path is not None
        else (repo_root / DEFAULT_ASI_CONFORMANCE_SCHEMA_REL),
        ersc_schema_path if ersc_schema_path is not None else (repo_root / DEFAULT_ERSC_SCHEMA_REL),
    )


def _validate_ersc_pqc_reference(
    ersc_schema: dict[str, Any] | None,
    violations: list[Violation],
) -> None:
    """Valida em modo fail-closed que ERSC-v0.1 referencia a política PQC e corte 2028-01-01."""
    label = f"{ERSC_CONTRACT_ID}.schema.json"
    if not isinstance(ersc_schema, dict):
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"schema consumidor {label} ausente ou inválido para checagem de referência cruzada PQC",
            )
        )
        return

    meta = ersc_schema.get("x-arkhe-contract")
    readonly_meta = meta.get("readonly_contract_refs") if isinstance(meta, dict) else None
    if (
        not isinstance(readonly_meta, dict)
        or readonly_meta.get("gate_g0_mutation_allowed") is not False
    ):
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: x-arkhe-contract.readonly_contract_refs.gate_g0_mutation_allowed deve ser false",
            )
        )
    else:
        aligned = readonly_meta.get("aligned_contracts_readonly")
        pqc_aligned_entry = None
        if isinstance(aligned, list):
            for entry in aligned:
                if isinstance(entry, dict) and entry.get("contract_id") == CONTRACT_ID:
                    pqc_aligned_entry = entry
                    break
        if (
            not isinstance(pqc_aligned_entry, dict)
            or pqc_aligned_entry.get("schema_path") != DEFAULT_SCHEMA_REL.as_posix()
            or pqc_aligned_entry.get("schema_id") != PQC_POLICY_SCHEMA_ID
            or pqc_aligned_entry.get("relation") != "READ_ONLY_REFERENCE"
        ):
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"{label}: x-arkhe-contract.readonly_contract_refs.aligned_contracts_readonly "
                    f"deve referenciar {CONTRACT_ID!r} em modo READ_ONLY_REFERENCE",
                )
            )

    defs = ersc_schema.get("$defs")
    if not isinstance(defs, dict):
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: bloco obrigatório $defs ausente para checagem PQC",
            )
        )
        return

    ro_ref_props = (
        defs.get("ReadonlyContractRef", {}).get("properties", {})
        if isinstance(defs.get("ReadonlyContractRef"), dict)
        else {}
    )
    ro_contract_enum = (
        ro_ref_props.get("contract_id", {}).get("enum")
        if isinstance(ro_ref_props.get("contract_id"), dict)
        else None
    )
    ro_path_enum = (
        ro_ref_props.get("schema_path", {}).get("enum")
        if isinstance(ro_ref_props.get("schema_path"), dict)
        else None
    )
    ro_id_enum = (
        ro_ref_props.get("schema_id", {}).get("enum")
        if isinstance(ro_ref_props.get("schema_id"), dict)
        else None
    )
    if (
        not isinstance(ro_contract_enum, list)
        or CONTRACT_ID not in ro_contract_enum
        or not isinstance(ro_path_enum, list)
        or DEFAULT_SCHEMA_REL.as_posix() not in ro_path_enum
        or not isinstance(ro_id_enum, list)
        or PQC_POLICY_SCHEMA_ID not in ro_id_enum
    ):
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.ReadonlyContractRef deve incluir {CONTRACT_ID!r} "
                f"com schema_path e schema_id canônicos",
            )
        )

    ro_refs_contracts = (
        defs.get("ReadonlyContractRefs", {}).get("properties", {}).get("contracts", {})
        if isinstance(defs.get("ReadonlyContractRefs"), dict)
        else {}
    )
    ro_all_of = ro_refs_contracts.get("allOf") if isinstance(ro_refs_contracts, dict) else None
    has_pqc_contains = False
    if isinstance(ro_all_of, list):
        for clause in ro_all_of:
            if not isinstance(clause, dict):
                continue
            contains = clause.get("contains")
            cid_const = (
                contains.get("properties", {}).get("contract_id", {}).get("const")
                if isinstance(contains, dict)
                else None
            )
            if cid_const == CONTRACT_ID:
                has_pqc_contains = True
                break
    if not has_pqc_contains:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.ReadonlyContractRefs.properties.contracts.allOf deve exigir "
                f"contains para {CONTRACT_ID!r}",
            )
        )

    prov_props = (
        defs.get("ProvenanceBinding", {}).get("properties", {})
        if isinstance(defs.get("ProvenanceBinding"), dict)
        else {}
    )
    prov_ref = (
        prov_props.get("pqc_transition_policy_ref", {}).get("const")
        if isinstance(prov_props.get("pqc_transition_policy_ref"), dict)
        else None
    )
    prov_cutoff = (
        prov_props.get("pqc_cutoff_date", {}).get("const")
        if isinstance(prov_props.get("pqc_cutoff_date"), dict)
        else None
    )
    if prov_ref != CONTRACT_ID or prov_cutoff != CUTOFF_DATE:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.ProvenanceBinding deve fixar pqc_transition_policy_ref={CONTRACT_ID!r} "
                f"e pqc_cutoff_date={CUTOFF_DATE!r} (obtido ref={prov_ref!r}, cutoff={prov_cutoff!r})",
            )
        )

    adk_props = (
        defs.get("AdkControls", {}).get("properties", {})
        if isinstance(defs.get("AdkControls"), dict)
        else {}
    )
    adk_pqc_satisfies = (
        adk_props.get("tool_call_integrity_plugin_satisfies_pqc_transition_policy", {}).get("const")
        if isinstance(
            adk_props.get("tool_call_integrity_plugin_satisfies_pqc_transition_policy"), dict
        )
        else None
    )
    adk_ref = (
        adk_props.get("pqc_transition_policy_ref", {}).get("const")
        if isinstance(adk_props.get("pqc_transition_policy_ref"), dict)
        else None
    )
    adk_cutoff = (
        adk_props.get("pqc_cutoff_date", {}).get("const")
        if isinstance(adk_props.get("pqc_cutoff_date"), dict)
        else None
    )
    if adk_pqc_satisfies is not False or adk_ref != CONTRACT_ID or adk_cutoff != CUTOFF_DATE:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.AdkControls deve fixar "
                "tool_call_integrity_plugin_satisfies_pqc_transition_policy=false, "
                f"pqc_transition_policy_ref={CONTRACT_ID!r} e pqc_cutoff_date={CUTOFF_DATE!r}",
            )
        )

    openai_props = (
        defs.get("OpenAiAgentsControls", {}).get("properties", {})
        if isinstance(defs.get("OpenAiAgentsControls"), dict)
        else {}
    )
    openai_cutoff = (
        openai_props.get("pqc_cutoff_date", {}).get("const")
        if isinstance(openai_props.get("pqc_cutoff_date"), dict)
        else None
    )
    if openai_cutoff != CUTOFF_DATE:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.OpenAiAgentsControls deve fixar pqc_cutoff_date={CUTOFF_DATE!r} "
                f"(obtido {openai_cutoff!r})",
            )
        )

    crewai_ref_props = (
        defs.get("CrewAiControls", {})
        .get("properties", {})
        .get("a2a_pqc_policy_ref", {})
        .get("properties", {})
        if isinstance(defs.get("CrewAiControls"), dict)
        else {}
    )
    crewai_cid = (
        crewai_ref_props.get("contract_id", {}).get("const")
        if isinstance(crewai_ref_props.get("contract_id"), dict)
        else None
    )
    crewai_cutoff = (
        crewai_ref_props.get("pqc_cutoff_date", {}).get("const")
        if isinstance(crewai_ref_props.get("pqc_cutoff_date"), dict)
        else None
    )
    if crewai_cid != CONTRACT_ID or crewai_cutoff != CUTOFF_DATE:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"{label}: $defs.CrewAiControls.a2a_pqc_policy_ref deve fixar "
                f"contract_id={CONTRACT_ID!r} e pqc_cutoff_date={CUTOFF_DATE!r}",
            )
        )


def validate_impacted_contract_references(
    homologation_schema: dict[str, Any] | None,
    evidence_schema: dict[str, Any] | None,
    wss_contract_doc: str | None,
    wss_conformance_doc: str | None = None,
    asi_conformance_schema: dict[str, Any] | None = None,
    ersc_schema: dict[str, Any] | None = _UNSET,
) -> tuple[Violation, ...]:
    """Valida em modo fail-closed o vínculo explícito `pqc_transition_policy` nos 6 consumidores."""
    violations: list[Violation] = []

    if ersc_schema is _UNSET:
        default_ersc_path = Path(__file__).resolve().parents[1] / DEFAULT_ERSC_SCHEMA_REL
        try:
            ersc_schema, _ = load_strict_json_file(default_ersc_path)
        except PqcPolicyVerifierError as exc:
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"falha ao carregar consumidor {ERSC_CONTRACT_ID}.schema.json: {exc}",
                )
            )
            ersc_schema = None

    schema_consumers: tuple[tuple[str, dict[str, Any] | None], ...] = (
        ("AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json", homologation_schema),
        ("AOS-EVIDENCE-001.schema.json", evidence_schema),
    )
    for label, consumer_schema in schema_consumers:
        if not isinstance(consumer_schema, dict):
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"schema consumidor {label} ausente ou inválido para checagem de referência cruzada PQC",
                )
            )
            continue
        meta = consumer_schema.get("x-aos-contract")
        if not isinstance(meta, dict):
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"bloco x-aos-contract ausente em {label} (exige {PQC_POLICY_CROSS_REF_KEY}={CONTRACT_ID!r})",
                )
            )
            continue
        observed_ref = meta.get(PQC_POLICY_CROSS_REF_KEY)
        if observed_ref != CONTRACT_ID:
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"referência cruzada PQC ausente ou divergente em {label} "
                    f"(x-aos-contract.{PQC_POLICY_CROSS_REF_KEY}): esperado {CONTRACT_ID!r}, "
                    f"obtido {observed_ref!r}",
                )
            )

    asi_label = "AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json"
    if not isinstance(asi_conformance_schema, dict):
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"schema consumidor {asi_label} ausente ou inválido para checagem de referência cruzada PQC",
            )
        )
    else:
        asi_meta = asi_conformance_schema.get("x-aos-contract")
        if not isinstance(asi_meta, dict):
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"bloco x-aos-contract ausente em {asi_label} "
                    f"(exige {ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY})",
                )
            )
        else:
            for dup_key in ASI_FORBIDDEN_DUPLICATE_PQC_KEYS:
                if dup_key in asi_meta:
                    violations.append(
                        Violation(
                            CODE_UNKNOWN_FIELD_REJECTED,
                            f"chave PQC duplicada proibida fora do SSOT em {asi_label} "
                            f"(x-aos-contract.{dup_key}): use exclusivamente "
                            f"{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}",
                        )
                    )
            readonly_refs = asi_meta.get(ASI_READONLY_REFS_KEY)
            asi_pqc_ref = (
                readonly_refs.get(ASI_PQC_SSOT_KEY) if isinstance(readonly_refs, dict) else None
            )
            if not isinstance(asi_pqc_ref, dict):
                violations.append(
                    Violation(
                        CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                        f"referência cruzada PQC SSOT ausente em {asi_label} "
                        f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY})",
                    )
                )
            else:
                if asi_pqc_ref.get("contract_id") != CONTRACT_ID:
                    violations.append(
                        Violation(
                            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                            f"referência cruzada PQC ausente ou divergente em {asi_label} "
                            f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}.contract_id): "
                            f"esperado {CONTRACT_ID!r}, obtido {asi_pqc_ref.get('contract_id')!r}",
                        )
                    )
                if asi_pqc_ref.get("schema_id") != PQC_POLICY_SCHEMA_ID:
                    violations.append(
                        Violation(
                            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                            f"schema_id PQC ausente ou divergente em {asi_label} "
                            f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}.schema_id): "
                            f"esperado {PQC_POLICY_SCHEMA_ID!r}, obtido {asi_pqc_ref.get('schema_id')!r}",
                        )
                    )
                if asi_pqc_ref.get("cutoff_date") != CUTOFF_DATE:
                    violations.append(
                        Violation(
                            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                            f"data de corte PQC ausente ou divergente em {asi_label} "
                            f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}.cutoff_date): "
                            f"esperado {CUTOFF_DATE!r}, obtido {asi_pqc_ref.get('cutoff_date')!r}",
                        )
                    )
                observed_profiles = asi_pqc_ref.get("signature_profiles")
                if not isinstance(observed_profiles, list) or set(observed_profiles) != set(
                    EXPECTED_CLOSED_SIGNATURE_PROFILES
                ):
                    violations.append(
                        Violation(
                            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                            f"signature_profiles PQC divergente em {asi_label} "
                            f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}.signature_profiles): "
                            f"obtido {observed_profiles!r}",
                        )
                    )
                observed_targets = asi_pqc_ref.get("post_cutoff_target_profiles")
                expected_targets = EXPECTED_X_AOS_LISTS["c14n_target_profile_ids"]
                if (
                    not isinstance(observed_targets, list)
                    or tuple(observed_targets) != expected_targets
                ):
                    violations.append(
                        Violation(
                            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                            f"post_cutoff_target_profiles PQC divergente em {asi_label} "
                            f"(x-aos-contract.{ASI_READONLY_REFS_KEY}.{ASI_PQC_SSOT_KEY}."
                            f"post_cutoff_target_profiles): esperado {list(expected_targets)!r}, "
                            f"obtido {observed_targets!r}",
                        )
                    )

    doc_consumers: tuple[tuple[str, str | None], ...] = (
        ("ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md", wss_contract_doc),
        ("AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md", wss_conformance_doc),
    )
    for doc_label, doc_text in doc_consumers:
        if not isinstance(doc_text, str):
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"documento consumidor {doc_label} ausente ou inválido",
                )
            )
            continue
        if WSS_PQC_POLICY_BINDING_RE.search(doc_text) is None:
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"{doc_label} deve declarar explicitamente "
                    f"{PQC_POLICY_CROSS_REF_KEY}: {CONTRACT_ID!r}",
                )
            )
        if CUTOFF_DATE not in doc_text:
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"{doc_label} deve referenciar a data de corte "
                    f"{CUTOFF_DATE!r} de {CONTRACT_ID}",
                )
            )
        if "ML-DSA-65" not in doc_text:
            violations.append(
                Violation(
                    CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                    f"{doc_label} deve referenciar o perfil alvo 'ML-DSA-65' de {CONTRACT_ID}",
                )
            )

    if isinstance(wss_conformance_doc, str):
        for req_marker in (
            CODE_ED25519_SIGN_DISALLOWED_POST_2028,
            "HYBRID_ED25519_ML_DSA_65",
            "ML_DSA_65",
            "legacy-use",
            "legacy-provenance",
        ):
            if req_marker not in wss_conformance_doc:
                violations.append(
                    Violation(
                        CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                        "AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md deve referenciar o marcador "
                        f"normativo {req_marker!r} de {CONTRACT_ID}",
                    )
                )

    _validate_ersc_pqc_reference(ersc_schema, violations)

    return _dedupe_and_sort_violations(violations)


def _load_impacted_contract_artifacts(
    homologation_schema_path: Path,
    evidence_schema_path: Path,
    wss_contract_doc_path: Path,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> tuple[
    dict[str, Any] | None,
    dict[str, Any] | None,
    str | None,
    str | None,
    dict[str, Any] | None,
    dict[str, Any] | None,
    list[Violation],
]:
    violations: list[Violation] = []
    homologation_schema: dict[str, Any] | None = None
    evidence_schema: dict[str, Any] | None = None
    wss_contract_doc: str | None = None
    wss_conformance_doc: str | None = None
    asi_conformance_schema: dict[str, Any] | None = None
    ersc_schema: dict[str, Any] | None = None

    resolved_wss_conformance_path = (
        wss_conformance_doc_path
        if wss_conformance_doc_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_WSS_CONFORMANCE_DOC_REL)
    )
    resolved_asi_conformance_path = (
        asi_conformance_schema_path
        if asi_conformance_schema_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_ASI_CONFORMANCE_SCHEMA_REL)
    )
    resolved_ersc_path = (
        ersc_schema_path
        if ersc_schema_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_ERSC_SCHEMA_REL)
    )

    try:
        homologation_schema, _ = load_strict_json_file(homologation_schema_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json: {exc}",
            )
        )

    try:
        evidence_schema, _ = load_strict_json_file(evidence_schema_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor AOS-EVIDENCE-001.schema.json: {exc}",
            )
        )

    try:
        wss_contract_doc, _ = load_text_file(wss_contract_doc_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md: {exc}",
            )
        )

    try:
        wss_conformance_doc, _ = load_text_file(resolved_wss_conformance_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md: {exc}",
            )
        )

    try:
        asi_conformance_schema, _ = load_strict_json_file(resolved_asi_conformance_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json: {exc}",
            )
        )

    try:
        ersc_schema, _ = load_strict_json_file(resolved_ersc_path)
    except PqcPolicyVerifierError as exc:
        violations.append(
            Violation(
                CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
                f"falha ao carregar consumidor {ERSC_CONTRACT_ID}.schema.json: {exc}",
            )
        )

    return (
        homologation_schema,
        evidence_schema,
        wss_contract_doc,
        wss_conformance_doc,
        asi_conformance_schema,
        ersc_schema,
        violations,
    )


def validate_impacted_contract_references_files(
    homologation_schema_path: Path,
    evidence_schema_path: Path,
    wss_contract_doc_path: Path,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> tuple[Violation, ...]:
    """Carrega os 6 artefatos consumidores e valida referências cruzadas em modo fail-closed."""
    resolved_wss_conformance_path = (
        wss_conformance_doc_path
        if wss_conformance_doc_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_WSS_CONFORMANCE_DOC_REL)
    )
    resolved_asi_conformance_path = (
        asi_conformance_schema_path
        if asi_conformance_schema_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_ASI_CONFORMANCE_SCHEMA_REL)
    )
    resolved_ersc_path = (
        ersc_schema_path
        if ersc_schema_path is not None
        else (Path(__file__).resolve().parents[1] / DEFAULT_ERSC_SCHEMA_REL)
    )
    (
        homologation_schema,
        evidence_schema,
        wss_contract_doc,
        wss_conformance_doc,
        asi_conformance_schema,
        ersc_schema,
        load_violations,
    ) = _load_impacted_contract_artifacts(
        homologation_schema_path,
        evidence_schema_path,
        wss_contract_doc_path,
        resolved_wss_conformance_path,
        resolved_asi_conformance_path,
        resolved_ersc_path,
    )
    violations = list(load_violations)
    violations.extend(
        validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )
    )
    return _dedupe_and_sort_violations(violations)


def validate_evaluation_semantics(payload: dict[str, Any]) -> tuple[Violation, ...]:
    """Valida invariantes semânticos fail-closed de `signature_evaluation`."""
    violations: list[Violation] = []

    if "policy_digest" in payload:
        policy_digest = payload.get("policy_digest")
        if not _is_valid_sha256_prefixed(policy_digest):
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    "policy_digest inválido (exige sha256:<64-hex> sem caracteres de controle): "
                    f"{policy_digest!r}",
                )
            )

    sig_eval = payload.get("signature_evaluation")
    if not isinstance(sig_eval, dict):
        violations.append(
            Violation(
                CODE_SCHEMA_VALIDATION_FAILED,
                "objeto obrigatório signature_evaluation ausente ou inválido",
            )
        )
        return _dedupe_and_sort_violations(violations)

    operation = sig_eval.get("operation")
    profile = sig_eval.get("signature_profile")
    evaluated_date = sig_eval.get("evaluated_date")
    usage_mode = sig_eval.get("usage_mode")
    legacy_provenance = sig_eval.get("legacy_provenance")
    verdict = sig_eval.get("verdict")
    rejection_code = sig_eval.get("rejection_code")

    if isinstance(legacy_provenance, dict):
        prov_id = legacy_provenance.get("provenance_id")
        if not isinstance(prov_id, str) or not prov_id.strip() or _contains_control_chars(prov_id):
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    "legacy_provenance.provenance_id inválido (não vazio e sem caracteres de "
                    f"controle): {prov_id!r}",
                )
            )
        artifact_digest = legacy_provenance.get("artifact_digest")
        if not _is_valid_sha256_prefixed(artifact_digest):
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    "legacy_provenance.artifact_digest inválido (exige sha256:<64-hex> sem "
                    f"caracteres de controle): {artifact_digest!r}",
                )
            )

    if not _is_valid_iso_date(evaluated_date):
        violations.append(
            Violation(
                CODE_INVALID_ISO_DATE,
                f"evaluated_date inválida (exige data ISO real YYYY-MM-DD): {evaluated_date!r}",
            )
        )
        return _dedupe_and_sort_violations(violations)

    if verdict == "REJECT_FAIL_CLOSED":
        if not isinstance(rejection_code, str) or rejection_code not in CANONICAL_REJECTION_CODES:
            violations.append(
                Violation(
                    CODE_INVALID_VERDICT_TRANSITION,
                    f"REJECT_FAIL_CLOSED exige rejection_code canônico, obtido {rejection_code!r}",
                )
            )
    elif rejection_code is not None:
        violations.append(
            Violation(
                CODE_INVALID_VERDICT_TRANSITION,
                f"veredito {verdict!r} não pode declarar rejection_code={rejection_code!r}",
            )
        )

    if isinstance(legacy_provenance, dict):
        prov_id = legacy_provenance.get("provenance_id")
        if not _is_single_line_non_empty_str(prov_id):
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    "legacy_provenance.provenance_id deve ser string não vazia em linha única "
                    "sem \\n ou \\r",
                )
            )
        artifact_digest = legacy_provenance.get("artifact_digest")
        if not _is_valid_sha256_prefixed(artifact_digest):
            violations.append(
                Violation(
                    CODE_SCHEMA_VALIDATION_FAILED,
                    "legacy_provenance.artifact_digest deve obedecer ao formato canônico "
                    "^sha256:[0-9a-f]{64}\\Z sem \\n ou \\r",
                )
            )

    is_post_cutoff = evaluated_date >= CUTOFF_DATE

    if profile == "ED25519":
        if operation == "sign":
            if is_post_cutoff:
                if (
                    verdict != "REJECT_FAIL_CLOSED"
                    or rejection_code != CODE_ED25519_SIGN_DISALLOWED_POST_2028
                ):
                    violations.append(
                        Violation(
                            CODE_ED25519_SIGN_DISALLOWED_POST_2028,
                            f"assinatura Ed25519 isolada em {evaluated_date} (>= {CUTOFF_DATE}) "
                            "é proibida e exige REJECT_FAIL_CLOSED com "
                            f"{CODE_ED25519_SIGN_DISALLOWED_POST_2028}",
                        )
                    )
            elif verdict not in {"ALLOW_DEPRECATED_WINDOW", "REJECT_FAIL_CLOSED"}:
                violations.append(
                    Violation(
                        CODE_INVALID_VERDICT_TRANSITION,
                        f"Ed25519 sign pré-corte (<= {ED25519_DEPRECATED_UNTIL}) exige "
                        f"ALLOW_DEPRECATED_WINDOW ou REJECT_FAIL_CLOSED, obtido {verdict!r}",
                    )
                )
        elif operation == "verify":
            if is_post_cutoff:
                if usage_mode == "legacy-use" and isinstance(legacy_provenance, dict):
                    origin_date = legacy_provenance.get("origin_signed_date")
                    if not _is_valid_iso_date(origin_date):
                        violations.append(
                            Violation(
                                CODE_INVALID_ISO_DATE,
                                f"legacy_provenance.origin_signed_date inválida: {origin_date!r}",
                            )
                        )
                    elif origin_date >= CUTOFF_DATE:
                        if (
                            verdict != "REJECT_FAIL_CLOSED"
                            or rejection_code != CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID
                        ):
                            violations.append(
                                Violation(
                                    CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
                                    f"legacy_provenance com origin_signed_date={origin_date} "
                                    f"(>= {CUTOFF_DATE}) é inválida e exige REJECT_FAIL_CLOSED com "
                                    f"{CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID}",
                                )
                            )
                    elif verdict not in {"ALLOW_LEGACY_VERIFY_ONLY", "REJECT_FAIL_CLOSED"}:
                        violations.append(
                            Violation(
                                CODE_INVALID_VERDICT_TRANSITION,
                                "verify Ed25519 pós-corte com legacy_provenance válida exige "
                                f"ALLOW_LEGACY_VERIFY_ONLY ou REJECT_FAIL_CLOSED, obtido {verdict!r}",
                            )
                        )
                else:
                    if (
                        verdict != "REJECT_FAIL_CLOSED"
                        or rejection_code != CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE
                    ):
                        violations.append(
                            Violation(
                                CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
                                f"verify Ed25519 isolado em {evaluated_date} (>= {CUTOFF_DATE}) "
                                "exige usage_mode='legacy-use' e legacy_provenance pré-corte",
                            )
                        )
            else:
                if verdict == "ALLOW":
                    violations.append(
                        Violation(
                            CODE_INVALID_VERDICT_TRANSITION,
                            f"verify Ed25519 na janela deprecated (<= {ED25519_DEPRECATED_UNTIL}) "
                            "não pode usar veredito irrestrito ALLOW",
                        )
                    )
                if isinstance(legacy_provenance, dict):
                    origin_date = legacy_provenance.get("origin_signed_date")
                    if not _is_valid_iso_date(origin_date):
                        violations.append(
                            Violation(
                                CODE_INVALID_ISO_DATE,
                                f"legacy_provenance.origin_signed_date inválida: {origin_date!r}",
                            )
                        )
                    elif origin_date >= CUTOFF_DATE:
                        violations.append(
                            Violation(
                                CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
                                f"legacy_provenance com origin_signed_date={origin_date} "
                                f"(>= {CUTOFF_DATE}) é inválida",
                            )
                        )
    elif profile in {"HYBRID_ED25519_ML_DSA_65", "ML_DSA_65"}:
        if usage_mode != "standard" or legacy_provenance is not None:
            violations.append(
                Violation(
                    CODE_INVALID_VERDICT_TRANSITION,
                    f"perfil alvo {profile!r} exige usage_mode='standard' e legacy_provenance=null",
                )
            )
        if verdict not in {"ALLOW", "REJECT_FAIL_CLOSED"}:
            violations.append(
                Violation(
                    CODE_INVALID_VERDICT_TRANSITION,
                    f"perfil alvo {profile!r} exige veredito ALLOW ou REJECT_FAIL_CLOSED, "
                    f"obtido {verdict!r}",
                )
            )

    return _dedupe_and_sort_violations(violations)


def verify_policy_evaluation(
    schema: dict[str, Any],
    c14n_profile: dict[str, Any],
    doc_content: str,
    payload: dict[str, Any],
    *,
    schema_path: str,
    schema_sha256: str,
    c14n_profile_path: str,
    c14n_profile_sha256: str,
    doc_path: str,
    doc_sha256: str,
    extra_violations: Sequence[Violation] = (),
) -> VerificationReport:
    """Valida um registro de avaliação contra schema, paridade C14N, documento e semântica."""
    violations: list[Violation] = list(extra_violations)
    violations.extend(validate_schema_contract(schema))
    violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    violations.extend(validate_normative_document(doc_content))

    validator = Draft202012Validator(schema)
    for err in sorted(
        validator.iter_errors(payload),
        key=lambda e: (list(e.absolute_path), e.validator, e.message),
    ):
        err_path = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
        code = (
            CODE_UNKNOWN_FIELD_REJECTED
            if err.validator == "additionalProperties"
            else CODE_SCHEMA_VALIDATION_FAILED
        )
        violations.append(Violation(code, f"schema em {err_path}: {err.message}"))

    if not _is_valid_sha256_prefixed(payload.get("policy_digest")):
        violations.append(
            Violation(
                CODE_SCHEMA_VALIDATION_FAILED,
                "policy_digest deve obedecer ao formato canônico ^sha256:[0-9a-f]{64}\\Z sem \\n ou \\r",
            )
        )

    violations.extend(validate_evaluation_semantics(payload))
    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0

    sig_eval = payload.get("signature_evaluation")
    summary: dict[str, Any] = {}
    if isinstance(sig_eval, dict):
        summary = {
            "evaluated_date": sig_eval.get("evaluated_date"),
            "operation": sig_eval.get("operation"),
            "rejection_code": sig_eval.get("rejection_code"),
            "signature_profile": sig_eval.get("signature_profile"),
            "usage_mode": sig_eval.get("usage_mode"),
            "verdict": sig_eval.get("verdict"),
        }

    return VerificationReport(
        mode="evaluation",
        passed=passed,
        status="VERIFIED_EVALUATION" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path,
        schema_sha256=schema_sha256,
        c14n_profile_path=c14n_profile_path,
        c14n_profile_sha256=c14n_profile_sha256,
        doc_path=doc_path,
        doc_sha256=doc_sha256,
        violations=sorted_violations,
        evaluation_summary=summary,
    )


def verify_schema_and_parity_files(
    schema_path: Path,
    c14n_profile_path: Path,
    doc_path: Path,
    homologation_schema_path: Path | None = None,
    evidence_schema_path: Path | None = None,
    wss_contract_doc_path: Path | None = None,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> VerificationReport:
    """Valida schema fechado, paridade C14N, documento normativo e referências cruzadas."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, c14n_sha256 = load_strict_json_file(c14n_profile_path)
    doc_content, doc_sha256 = load_text_file(doc_path)
    hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path = (
        _resolve_impacted_contract_paths(
            homologation_schema_path,
            evidence_schema_path,
            wss_contract_doc_path,
            wss_conformance_doc_path,
            asi_conformance_schema_path,
            ersc_schema_path,
        )
    )

    violations: list[Violation] = []
    violations.extend(validate_schema_contract(schema))
    violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    violations.extend(validate_normative_document(doc_content))
    violations.extend(
        validate_impacted_contract_references_files(
            hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path
        )
    )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        c14n_profile_path=c14n_profile_path.as_posix(),
        c14n_profile_sha256=c14n_sha256,
        doc_path=doc_path.as_posix(),
        doc_sha256=doc_sha256,
        violations=sorted_violations,
    )


def verify_evaluation_file(
    evaluation_path: Path,
    schema_path: Path,
    c14n_profile_path: Path,
    doc_path: Path,
    homologation_schema_path: Path | None = None,
    evidence_schema_path: Path | None = None,
    wss_contract_doc_path: Path | None = None,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> VerificationReport:
    """Carrega e valida um arquivo JSON de avaliação da política PQC."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, c14n_sha256 = load_strict_json_file(c14n_profile_path)
    doc_content, doc_sha256 = load_text_file(doc_path)
    payload, _ = load_strict_json_file(evaluation_path)
    hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path = (
        _resolve_impacted_contract_paths(
            homologation_schema_path,
            evidence_schema_path,
            wss_contract_doc_path,
            wss_conformance_doc_path,
            asi_conformance_schema_path,
            ersc_schema_path,
        )
    )
    cross_ref_violations = validate_impacted_contract_references_files(
        hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path
    )
    return verify_policy_evaluation(
        schema,
        c14n_profile,
        doc_content,
        payload,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        c14n_profile_path=c14n_profile_path.as_posix(),
        c14n_profile_sha256=c14n_sha256,
        doc_path=doc_path.as_posix(),
        doc_sha256=doc_sha256,
        extra_violations=cross_ref_violations,
    )


def build_policy_evaluation_fixture(
    *,
    operation: str = "sign",
    signature_profile: str = "HYBRID_ED25519_ML_DSA_65",
    evaluated_date: str = CUTOFF_DATE,
    usage_mode: str = "standard",
    legacy_provenance: dict[str, Any] | None = None,
    verdict: str = "ALLOW",
    rejection_code: str | None = None,
) -> dict[str, Any]:
    """Constrói um registro determinístico de avaliação da política PQC."""
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "substrate": CANONICAL_SUBSTRATE,
        "transition_policy": {
            "cutoff_date": CUTOFF_DATE,
            "ed25519_deprecation_window": {
                "algorithm": "Ed25519",
                "status": "deprecated",
                "deprecated_until": ED25519_DEPRECATED_UNTIL,
                "sign_allowed_until": ED25519_DEPRECATED_UNTIL,
            },
            "post_cutoff_policy": {
                "effective_from": CUTOFF_DATE,
                "ed25519_sign_status": "disallowed",
                "ed25519_verify_mode": "legacy-use",
                "ed25519_verify_requires": "legacy-provenance",
                "isolated_ed25519_post_cutoff_action": "REJECT_FAIL_CLOSED",
            },
            "target_profiles": {
                "hybrid": {
                    "label": "Ed25519 + ML-DSA-65",
                    "c14n_profile_id": "HYBRID_ED25519_ML_DSA_65",
                    "acceptance_policy": HYBRID_ACCEPTANCE_POLICY,
                },
                "pqc_only": {
                    "label": "ML-DSA-65",
                    "c14n_profile_id": "ML_DSA_65",
                    "standard": "FIPS 204",
                },
            },
        },
        "signature_evaluation": {
            "operation": operation,
            "signature_profile": signature_profile,
            "evaluated_date": evaluated_date,
            "usage_mode": usage_mode,
            "legacy_provenance": legacy_provenance,
            "verdict": verdict,
            "rejection_code": rejection_code,
        },
        "policy_digest": "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
    }


def _valid_legacy_provenance() -> dict[str, str]:
    return {
        "provenance_id": "legacy-receipt-2027-12-31-0001",
        "origin_signed_date": ED25519_DEPRECATED_UNTIL,
        "artifact_digest": (
            "sha256:abcdef0123456789abcdef0123456789abcdef0123456789abcdef0123456789"
        ),
    }


def _make_evaluation_self_test_cases() -> tuple[
    tuple[str, dict[str, Any], bool, str | None],
    ...,
]:
    extra_root = build_policy_evaluation_fixture()
    extra_root["unexpected_root_field"] = True

    extra_policy = build_policy_evaluation_fixture()
    extra_policy["transition_policy"]["grace_period_bypass"] = True

    extra_eval = build_policy_evaluation_fixture()
    extra_eval["signature_evaluation"]["allow_legacy_sign"] = True

    extra_prov = build_policy_evaluation_fixture(
        operation="verify",
        signature_profile="ED25519",
        evaluated_date=CUTOFF_DATE,
        usage_mode="legacy-use",
        legacy_provenance=_valid_legacy_provenance(),
        verdict="ALLOW_LEGACY_VERIFY_ONLY",
        rejection_code=None,
    )
    extra_prov["signature_evaluation"]["legacy_provenance"]["unverified_override"] = True

    tampered_cutoff = build_policy_evaluation_fixture()
    tampered_cutoff["transition_policy"]["cutoff_date"] = "2029-01-01"

    forged_prov_at_cutoff = _valid_legacy_provenance()
    forged_prov_at_cutoff["origin_signed_date"] = CUTOFF_DATE

    forged_prov_after_cutoff = _valid_legacy_provenance()
    forged_prov_after_cutoff["origin_signed_date"] = "2028-02-01"

    trailing_nl_policy_digest = build_policy_evaluation_fixture()
    trailing_nl_policy_digest["policy_digest"] = f"{trailing_nl_policy_digest['policy_digest']}\n"

    trailing_nl_legacy_prov = _valid_legacy_provenance()
    trailing_nl_legacy_prov["artifact_digest"] = f"{trailing_nl_legacy_prov['artifact_digest']}\n"

    trailing_nl_legacy_payload = build_policy_evaluation_fixture(
        operation="verify",
        signature_profile="ED25519",
        evaluated_date=CUTOFF_DATE,
        usage_mode="legacy-use",
        legacy_provenance=trailing_nl_legacy_prov,
        verdict="ALLOW_LEGACY_VERIFY_ONLY",
        rejection_code=None,
    )

    return (
        (
            "positive_ed25519_sign_pre_cutoff_deprecated",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ED25519",
                evaluated_date=ED25519_DEPRECATED_UNTIL,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW_DEPRECATED_WINDOW",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "positive_ed25519_verify_pre_cutoff_deprecated",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date=ED25519_DEPRECATED_UNTIL,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW_DEPRECATED_WINDOW",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "positive_ed25519_sign_post_cutoff_explicit_reject",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="REJECT_FAIL_CLOSED",
                rejection_code=CODE_ED25519_SIGN_DISALLOWED_POST_2028,
            ),
            True,
            None,
        ),
        (
            "positive_ed25519_verify_post_cutoff_legacy_provenance",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="legacy-use",
                legacy_provenance=_valid_legacy_provenance(),
                verdict="ALLOW_LEGACY_VERIFY_ONLY",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "positive_hybrid_sign_post_cutoff",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="HYBRID_ED25519_ML_DSA_65",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "positive_ml_dsa_65_sign_post_cutoff",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ML_DSA_65",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "positive_ml_dsa_65_verify_post_cutoff",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ML_DSA_65",
                evaluated_date="2028-06-15",
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            True,
            None,
        ),
        (
            "negative_ed25519_sign_post_cutoff_allow_deprecated",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW_DEPRECATED_WINDOW",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        ),
        (
            "negative_ed25519_sign_post_cutoff_allow",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ED25519",
                evaluated_date="2028-06-15",
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        ),
        (
            "negative_ed25519_verify_post_cutoff_standard_no_legacy",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        ),
        (
            "negative_ed25519_verify_post_cutoff_null_provenance",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="legacy-use",
                legacy_provenance=None,
                verdict="ALLOW_LEGACY_VERIFY_ONLY",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        ),
        (
            "negative_ed25519_verify_post_cutoff_forged_origin_at_cutoff",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date="2028-02-01",
                usage_mode="legacy-use",
                legacy_provenance=forged_prov_at_cutoff,
                verdict="ALLOW_LEGACY_VERIFY_ONLY",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        ),
        (
            "negative_ed25519_verify_post_cutoff_forged_origin_after_cutoff",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date="2028-03-01",
                usage_mode="legacy-use",
                legacy_provenance=forged_prov_after_cutoff,
                verdict="ALLOW_LEGACY_VERIFY_ONLY",
                rejection_code=None,
            ),
            False,
            CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
        ),
        (
            "negative_ed25519_verify_pre_cutoff_unrestricted_allow",
            build_policy_evaluation_fixture(
                operation="verify",
                signature_profile="ED25519",
                evaluated_date=ED25519_DEPRECATED_UNTIL,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            False,
            CODE_INVALID_VERDICT_TRANSITION,
        ),
        (
            "negative_unknown_field_root",
            extra_root,
            False,
            CODE_UNKNOWN_FIELD_REJECTED,
        ),
        (
            "negative_unknown_field_transition_policy",
            extra_policy,
            False,
            CODE_UNKNOWN_FIELD_REJECTED,
        ),
        (
            "negative_unknown_field_signature_evaluation",
            extra_eval,
            False,
            CODE_UNKNOWN_FIELD_REJECTED,
        ),
        (
            "negative_unknown_field_legacy_provenance",
            extra_prov,
            False,
            CODE_UNKNOWN_FIELD_REJECTED,
        ),
        (
            "negative_tampered_cutoff_date",
            tampered_cutoff,
            False,
            CODE_SCHEMA_VALIDATION_FAILED,
        ),
        (
            "negative_silent_reject_without_code",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="ED25519",
                evaluated_date=CUTOFF_DATE,
                usage_mode="standard",
                legacy_provenance=None,
                verdict="REJECT_FAIL_CLOSED",
                rejection_code=None,
            ),
            False,
            CODE_INVALID_VERDICT_TRANSITION,
        ),
        (
            "negative_invalid_calendar_date",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="HYBRID_ED25519_ML_DSA_65",
                evaluated_date="2028-02-30",
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            False,
            CODE_INVALID_ISO_DATE,
        ),
        (
            "negative_trailing_newline_policy_digest",
            trailing_nl_policy_digest,
            False,
            CODE_SCHEMA_VALIDATION_FAILED,
        ),
        (
            "negative_trailing_newline_evaluated_date",
            build_policy_evaluation_fixture(
                operation="sign",
                signature_profile="HYBRID_ED25519_ML_DSA_65",
                evaluated_date="2028-01-01\n",
                usage_mode="standard",
                legacy_provenance=None,
                verdict="ALLOW",
                rejection_code=None,
            ),
            False,
            CODE_INVALID_ISO_DATE,
        ),
        (
            "negative_trailing_newline_legacy_artifact_digest",
            trailing_nl_legacy_payload,
            False,
            CODE_SCHEMA_VALIDATION_FAILED,
        ),
    )


def _make_contract_mutation_self_test_cases(
    schema: dict[str, Any],
    c14n_profile: dict[str, Any],
    doc_content: str,
    homologation_schema: dict[str, Any],
    evidence_schema: dict[str, Any],
    wss_contract_doc: str,
    wss_conformance_doc: str,
    asi_conformance_schema: dict[str, Any],
    ersc_schema: dict[str, Any],
) -> tuple[tuple[str, Callable[[], tuple[Violation, ...]], str], ...]:
    def _open_schema() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(schema)
        mutated["properties"]["signature_evaluation"]["additionalProperties"] = True
        return validate_schema_contract(mutated)

    def _c14n_enum_drift() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(c14n_profile)
        mutated["signature_profiles"]["closed_enum"] = ["ED25519", "ML_DSA_65"]
        return validate_c14n_profile_parity(schema, mutated)

    def _schema_epistemic_promotion() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(schema)
        mutated["x-aos-contract"]["implementation_status"] = "AUTHORIZED"
        mutated["x-aos-contract"]["freeze_status"] = "FREEZE_AUTHORIZED"
        return validate_schema_contract(mutated)

    def _doc_missing_locks() -> tuple[Violation, ...]:
        mutated = doc_content.replace("IMPLEMENTATION = NOT_AUTHORIZED", "IMPLEMENTATION = OK")
        mutated = mutated.replace("FREEZE = NOT_AUTHORIZED", "FREEZE = OK")
        return validate_normative_document(mutated)

    def _doc_forged_freeze() -> tuple[Violation, ...]:
        mutated = f"{doc_content}\n| Freeze | `FREEZE_AUTHORIZED` |\n"
        return validate_normative_document(mutated)

    def _homologation_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(homologation_schema)
        mutated.get("x-aos-contract", {}).pop(PQC_POLICY_CROSS_REF_KEY, None)
        return validate_impacted_contract_references(
            mutated,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )

    def _evidence_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(evidence_schema)
        mutated.get("x-aos-contract", {}).pop(PQC_POLICY_CROSS_REF_KEY, None)
        return validate_impacted_contract_references(
            homologation_schema,
            mutated,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )

    def _wss_doc_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = wss_contract_doc.replace(CONTRACT_ID, "REMOVED_POLICY")
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            mutated,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )

    def _wss_conformance_doc_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = wss_conformance_doc.replace(CONTRACT_ID, "REMOVED_POLICY")
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            mutated,
            asi_conformance_schema,
            ersc_schema,
        )

    def _asi_conformance_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(asi_conformance_schema)
        mutated.get("x-aos-contract", {}).get(ASI_READONLY_REFS_KEY, {}).pop(ASI_PQC_SSOT_KEY, None)
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            mutated,
            ersc_schema,
        )

    def _asi_conformance_cutoff_drift() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(asi_conformance_schema)
        mutated.get("x-aos-contract", {}).get(ASI_READONLY_REFS_KEY, {}).get(ASI_PQC_SSOT_KEY, {})[
            "cutoff_date"
        ] = "2099-01-01"
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            mutated,
            ersc_schema,
        )

    def _asi_conformance_duplicate_pqc_key() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(asi_conformance_schema)
        mutated.get("x-aos-contract", {})["pqc_cutoff_date"] = CUTOFF_DATE
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            mutated,
            ersc_schema,
        )

    def _ersc_missing_pqc_ref() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(ersc_schema)
        ro_refs = mutated.get("$defs", {}).get("ReadonlyContractRefs", {})
        contracts_prop = ro_refs.get("properties", {}).get("contracts", {})
        all_of = contracts_prop.get("allOf", [])
        contracts_prop["allOf"] = [
            clause
            for clause in all_of
            if clause.get("contains", {}).get("properties", {}).get("contract_id", {}).get("const")
            != CONTRACT_ID
        ]
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            mutated,
        )

    def _ersc_cutoff_drift() -> tuple[Violation, ...]:
        mutated = copy.deepcopy(ersc_schema)
        mutated["$defs"]["ProvenanceBinding"]["properties"]["pqc_cutoff_date"]["const"] = (
            "2099-01-01"
        )
        return validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            mutated,
        )

    return (
        ("negative_schema_open_additional_properties", _open_schema, CODE_UNKNOWN_FIELD_REJECTED),
        ("negative_c14n_profile_enum_drift", _c14n_enum_drift, CODE_PROFILE_PARITY_DRIFT),
        (
            "negative_schema_epistemic_lock_promotion",
            _schema_epistemic_promotion,
            CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
        ),
        (
            "negative_doc_missing_implementation_and_freeze_locks",
            _doc_missing_locks,
            CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
        ),
        (
            "negative_doc_forged_freeze_authorized",
            _doc_forged_freeze,
            CODE_EPISTEMIC_PROMOTION_FORBIDDEN,
        ),
        (
            "negative_homologation_schema_missing_pqc_policy_ref",
            _homologation_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_evidence_schema_missing_pqc_policy_ref",
            _evidence_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_wss_contract_missing_pqc_policy_ref",
            _wss_doc_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_wss_endpoint_conformance_missing_pqc_policy_ref",
            _wss_conformance_doc_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_asi_conformance_schema_missing_pqc_policy_ref",
            _asi_conformance_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_asi_conformance_schema_cutoff_date_drift",
            _asi_conformance_cutoff_drift,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_asi_conformance_schema_duplicate_top_level_pqc_key",
            _asi_conformance_duplicate_pqc_key,
            CODE_UNKNOWN_FIELD_REJECTED,
        ),
        (
            "negative_ersc_schema_missing_pqc_policy_ref",
            _ersc_missing_pqc_ref,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
        (
            "negative_ersc_schema_cutoff_date_drift",
            _ersc_cutoff_drift,
            CODE_IMPACTED_CONTRACT_CROSS_REF_MISSING,
        ),
    )


def run_self_test(
    schema_path: Path,
    c14n_profile_path: Path,
    doc_path: Path,
    homologation_schema_path: Path | None = None,
    evidence_schema_path: Path | None = None,
    wss_contract_doc_path: Path | None = None,
    wss_conformance_doc_path: Path | None = None,
    asi_conformance_schema_path: Path | None = None,
    ersc_schema_path: Path | None = None,
) -> VerificationReport:
    """Executa autoteste determinístico offline e fail-closed sem uso de `assert`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    c14n_profile, c14n_sha256 = load_strict_json_file(c14n_profile_path)
    doc_content, doc_sha256 = load_text_file(doc_path)
    hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path = (
        _resolve_impacted_contract_paths(
            homologation_schema_path,
            evidence_schema_path,
            wss_contract_doc_path,
            wss_conformance_doc_path,
            asi_conformance_schema_path,
            ersc_schema_path,
        )
    )
    (
        homologation_schema,
        evidence_schema,
        wss_contract_doc,
        wss_conformance_doc,
        asi_conformance_schema,
        ersc_schema,
        consumer_load_violations,
    ) = _load_impacted_contract_artifacts(
        hom_path, ev_path, wss_path, wss_conf_path, asi_conf_path, ersc_path
    )

    violations: list[Violation] = []
    violations.extend(validate_schema_contract(schema))
    violations.extend(validate_c14n_profile_parity(schema, c14n_profile))
    violations.extend(validate_normative_document(doc_content))
    violations.extend(consumer_load_violations)
    violations.extend(
        validate_impacted_contract_references(
            homologation_schema,
            evidence_schema,
            wss_contract_doc,
            wss_conformance_doc,
            asi_conformance_schema,
            ersc_schema,
        )
    )

    if violations:
        sorted_violations = _dedupe_and_sort_violations(violations)
        return VerificationReport(
            mode="self_test",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
            c14n_profile_path=c14n_profile_path.as_posix(),
            c14n_profile_sha256=c14n_sha256,
            doc_path=doc_path.as_posix(),
            doc_sha256=doc_sha256,
            violations=sorted_violations,
            self_test_summary={
                "cases": [],
                "cases_failed": 0,
                "cases_passed": 0,
                "cases_total": 0,
                "schema_verified": False,
            },
        )

    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, payload, expect_pass, expected_code in _make_evaluation_self_test_cases():
        case_report = verify_policy_evaluation(
            schema,
            c14n_profile,
            doc_content,
            payload,
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
            c14n_profile_path=c14n_profile_path.as_posix(),
            c14n_profile_sha256=c14n_sha256,
            doc_path=doc_path.as_posix(),
            doc_sha256=doc_sha256,
        )
        observed_codes = sorted({v.code for v in case_report.violations})
        if expect_pass:
            case_ok = case_report.passed and len(observed_codes) == 0
        else:
            case_ok = (not case_report.passed) and (
                expected_code is None or expected_code in observed_codes
            )

        if case_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    expected_code or CODE_SCHEMA_VALIDATION_FAILED,
                    f"falha no autoteste {case_id!r}: esperado passed={expect_pass} "
                    f"e código={expected_code!r}, obtido passed={case_report.passed} "
                    f"e códigos={observed_codes}",
                )
            )

        case_records.append(
            {
                "case_id": case_id,
                "expected_code": expected_code,
                "expected_pass": expect_pass,
                "observed_codes": observed_codes,
                "passed": case_ok,
            }
        )

    for case_id, runner, expected_code in _make_contract_mutation_self_test_cases(
        schema,
        c14n_profile,
        doc_content,
        homologation_schema if isinstance(homologation_schema, dict) else {},
        evidence_schema if isinstance(evidence_schema, dict) else {},
        wss_contract_doc if isinstance(wss_contract_doc, str) else "",
        wss_conformance_doc if isinstance(wss_conformance_doc, str) else "",
        asi_conformance_schema if isinstance(asi_conformance_schema, dict) else {},
        ersc_schema if isinstance(ersc_schema, dict) else {},
    ):
        observed_violations = runner()
        observed_codes = sorted({v.code for v in observed_violations})
        case_ok = expected_code in observed_codes
        if case_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    expected_code,
                    f"falha no autoteste de mutação {case_id!r}: esperado código={expected_code!r}, "
                    f"obtido códigos={observed_codes}",
                )
            )
        case_records.append(
            {
                "case_id": case_id,
                "expected_code": expected_code,
                "expected_pass": False,
                "observed_codes": observed_codes,
                "passed": case_ok,
            }
        )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0 and cases_failed == 0
    return VerificationReport(
        mode="self_test",
        passed=passed,
        status="VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        c14n_profile_path=c14n_profile_path.as_posix(),
        c14n_profile_sha256=c14n_sha256,
        doc_path=doc_path.as_posix(),
        doc_sha256=doc_sha256,
        violations=sorted_violations,
        self_test_summary={
            "cases": case_records,
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
            "schema_verified": True,
        },
    )


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico (chaves ordenadas)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed da política "
            "AOS-PQC-TRANSITION-POLICY-v0.1 (compatível com python3 -O)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório arkhe-os.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-PQC-TRANSITION-POLICY-v0.1.schema.json.",
    )
    parser.add_argument(
        "--c14n-profile",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-JSON-C14N-1-PROFILE.json.",
    )
    parser.add_argument(
        "--doc",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-PQC-TRANSITION-POLICY-v0.1.md.",
    )
    parser.add_argument(
        "--homologation-schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json.",
    )
    parser.add_argument(
        "--evidence-schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-EVIDENCE-001.schema.json.",
    )
    parser.add_argument(
        "--wss-contract-doc",
        type=Path,
        default=None,
        help="Caminho opcional para ARKHE-OS-WSS-INTEGRATION-CONTRACT-v0.1.md.",
    )
    parser.add_argument(
        "--wss-conformance-doc",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-WSS-ENDPOINT-CONFORMANCE-v0.1.md.",
    )
    parser.add_argument(
        "--asi-conformance-schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json.",
    )
    parser.add_argument(
        "--ersc-schema",
        type=Path,
        default=None,
        help="Caminho opcional para ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida schema fechado, paridade C14N e documento normativo (padrão sem --evaluation).",
    )
    parser.add_argument(
        "--evaluation",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de registro de avaliação da política PQC.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa autoteste determinístico offline fail-closed.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite saída determinística em JSON.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    schema_path = args.schema if args.schema is not None else (args.repo_root / DEFAULT_SCHEMA_REL)
    c14n_path = (
        args.c14n_profile
        if args.c14n_profile is not None
        else (args.repo_root / DEFAULT_C14N_PROFILE_REL)
    )
    doc_path = args.doc if args.doc is not None else (args.repo_root / DEFAULT_DOC_REL)
    homologation_schema_path = (
        args.homologation_schema
        if args.homologation_schema is not None
        else (args.repo_root / DEFAULT_HOMOLOGATION_SCHEMA_REL)
    )
    evidence_schema_path = (
        args.evidence_schema
        if args.evidence_schema is not None
        else (args.repo_root / DEFAULT_EVIDENCE_SCHEMA_REL)
    )
    wss_contract_doc_path = (
        args.wss_contract_doc
        if args.wss_contract_doc is not None
        else (args.repo_root / DEFAULT_WSS_CONTRACT_DOC_REL)
    )
    wss_conformance_doc_path = (
        args.wss_conformance_doc
        if args.wss_conformance_doc is not None
        else (args.repo_root / DEFAULT_WSS_CONFORMANCE_DOC_REL)
    )
    asi_conformance_schema_path = (
        args.asi_conformance_schema
        if args.asi_conformance_schema is not None
        else (args.repo_root / DEFAULT_ASI_CONFORMANCE_SCHEMA_REL)
    )
    ersc_schema_path = (
        args.ersc_schema
        if args.ersc_schema is not None
        else (args.repo_root / DEFAULT_ERSC_SCHEMA_REL)
    )

    if args.self_test:
        mode = "self_test"
    elif args.evaluation is not None and not args.check_schema:
        mode = "evaluation"
    else:
        mode = "schema_only"

    try:
        if args.self_test:
            if args.evaluation is not None or args.check_schema:
                raise PqcPolicyVerifierError(
                    CODE_CLI_ARGUMENT_CONFLICT,
                    "--self-test não pode ser combinado com --evaluation ou --check-schema",
                )
            report = run_self_test(
                schema_path,
                c14n_path,
                doc_path,
                homologation_schema_path,
                evidence_schema_path,
                wss_contract_doc_path,
                wss_conformance_doc_path,
                asi_conformance_schema_path,
                ersc_schema_path,
            )
        elif args.evaluation is not None and args.check_schema:
            raise PqcPolicyVerifierError(
                CODE_CLI_ARGUMENT_CONFLICT,
                "--evaluation não pode ser combinado com --check-schema",
            )
        elif args.evaluation is not None:
            report = verify_evaluation_file(
                args.evaluation,
                schema_path,
                c14n_path,
                doc_path,
                homologation_schema_path,
                evidence_schema_path,
                wss_contract_doc_path,
                wss_conformance_doc_path,
                asi_conformance_schema_path,
                ersc_schema_path,
            )
        else:
            report = verify_schema_and_parity_files(
                schema_path,
                c14n_path,
                doc_path,
                homologation_schema_path,
                evidence_schema_path,
                wss_contract_doc_path,
                wss_conformance_doc_path,
                asi_conformance_schema_path,
                ersc_schema_path,
            )
    except PqcPolicyVerifierError as exc:
        error_report = VerificationReport(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256="",
            c14n_profile_path=c14n_path.as_posix(),
            c14n_profile_sha256="",
            doc_path=doc_path.as_posix(),
            doc_sha256="",
            violations=(Violation(exc.code, str(exc)),),
        )
        if args.json:
            print(format_report_json(error_report))
        else:
            print(f"FAIL_CLOSED [{exc.code}]: {exc}", file=sys.stderr)
        return 1

    if args.json:
        print(format_report_json(report))
    else:
        print(f"[{report.status}] {CONTRACT_ID} (mode={report.mode})")
        for violation in report.violations:
            print(f"  - [{violation.code}] {violation.message}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
