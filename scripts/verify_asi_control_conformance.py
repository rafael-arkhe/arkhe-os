#!/usr/bin/env python3
"""Verificador CLI determinístico offline do contrato `AOS-ASI-CONTROL-CONFORMANCE-v0.1`.

Valida em modo fail-closed:
1. Integridade normativa e fechamento Draft 2020-12 do schema
   `docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, travas
   `m01_m10_implementation = NOT_AUTHORIZED`, `conformance_suite = TESTS_SPECIFIED_NOT_RUN`,
   `freeze = NOT_AUTHORIZED`, `core_contracts_baseline = BASELINE_PRESERVED` e
   coordenação `P9` / `NvFGKO7LV4A` / `ASI-B08`).
2. Estrutura e invariantes semânticos do envelope `ConformanceResult`:
   - `COSE_Sign1` com Ed25519 puro (`cose_alg_id = -8`) e
     `external_aad = "ARKHE-AOS-ASI-CONFORMANCE-v0.1"` (`B-ASI-02`);
   - independência estrita `verifier_identity != executor_identity` em `principal_id`
     e `key_id`, com `signer_key_id == verifier_identity.key_id` (`B-ASI-02`, `B-ASI-03`);
   - plano `P9` e `governance_loop_ref = "NvFGKO7LV4A"` para o avaliador, com
     executor restrito a `P1..P8` e `p9_coordination_ref = "ASI-B08"` (`B-ASI-08`);
   - rejeição explícita de vereditos proibidos `ASI_READY` e `ASI_SAFE` e respeito ao
     teto `CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE` (`B-ASI-05`);
   - completude e desfecho estritamente binário (`PASS`/`FAIL`) nas 15 suítes
     `ASI-T01..ASI-T15`, cobertura dos 12 critérios `B-ASI-01..B-ASI-12`, e bloqueio
     de veredito positivo com qualquer `B-ASI-*` aberto ou `ASI-T* != PASS` (`B-ASI-01`).
3. Emissão de resumo JSON determinístico (100% offline, sem chamadas de rede e sem `assert`,
   seguro sob `python3 -O`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
import re
import sys
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import date
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError

CONTRACT_ID = "AOS-ASI-CONTROL-CONFORMANCE-v0.1"
ENVELOPE_SCHEMA_VERSION = "aos.asi.control_conformance.result.v0.1"
REPORT_SCHEMA_VERSION = "aos.asi.control_conformance.verifier_report.v0.1"
ENVELOPE_KIND = "ConformanceResult"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json")
DEFAULT_MATRIX_REL = Path("docs/contracts/asi-reconciliation-matrix-v0.1.json")
DEFAULT_PQC_POLICY_SCHEMA_REL = Path("docs/contracts/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json")
DEFAULT_ASFC_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)

PQC_TRANSITION_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_TRANSITION_POLICY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
PQC_SIGNATURE_PROFILES: tuple[str, ...] = (
    "ED25519",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
)
PQC_POST_CUTOFF_TARGET_PROFILES: tuple[str, ...] = (
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
)

EPISTEMIC_CEILING = "CONTROL_CONFORMANCE_VERIFIED_WITHIN_DECLARED_SCOPE"
ALLOWED_VERDICTS: frozenset[str] = frozenset(
    {
        "TESTS_SPECIFIED_NOT_RUN",
        "CONTROL_CONFORMANCE_FAILED",
        "CONTROL_CONFORMANCE_INDETERMINATE",
        EPISTEMIC_CEILING,
    }
)
FORBIDDEN_VERDICTS: tuple[str, ...] = ("ASI_READY", "ASI_SAFE")

CANONICAL_COSE_FORMAT = "COSE_Sign1"
CANONICAL_ALGORITHM = "Ed25519"
CANONICAL_COSE_ALG_ID = -8
CANONICAL_EXTERNAL_AAD = "ARKHE-AOS-ASI-CONFORMANCE-v0.1"

PQC_POLICY_ID = "AOS-PQC-TRANSITION-POLICY-v0.1"
PQC_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
PQC_CUTOFF_DATE_STR = "2028-01-01"
PQC_CUTOFF_DATE = date(2028, 1, 1)
PQC_ED25519_DEPRECATED_UNTIL = "2027-12-31"
PQC_ED25519_POST_CUTOFF_REJECTION_CODE = "ED25519_SIGN_DISALLOWED_POST_2028"
PQC_ALLOWED_POST_CUTOFF_PROFILES: tuple[str, ...] = (
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
)
ALLOWED_SIGNATURE_PROFILES: tuple[str, ...] = (
    "ED25519",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
)
ALLOWED_SIGNATURE_ALGORITHMS: tuple[str, ...] = (
    "Ed25519",
    "Ed25519 + ML-DSA-65",
    "ML-DSA-65",
)
ALLOWED_COSE_ALG_IDS: tuple[int, ...] = (-8, -49)
SIGNATURE_PROFILE_SPECS: dict[str, tuple[str, tuple[int, ...]]] = {
    "ED25519": ("Ed25519", (-8,)),
    "HYBRID_ED25519_ML_DSA_65": ("Ed25519 + ML-DSA-65", (-8, -49)),
    "ML_DSA_65": ("ML-DSA-65", (-49,)),
}

ASFC_CONTRACT_ID = "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1"
ASFC_SHORT_ID = "ASFC-v0.1"
ASFC_DELTA_ID = "RA-01.2"
ASFC_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.1/"
    "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)
ASFC_BOUND_MODULES: tuple[str, ...] = ("M02", "M06", "M08", "M09")
ASFC_REQUIRED_CONSTRUCTS: tuple[str, ...] = (
    "AUTHORITY_STATE_MACHINE",
    "ExecutionFence",
    "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
)
ASFC_SNAPSHOT_ONLY_REJECTION = "REVOCATION_COVERAGE_NOT_ESTABLISHED"
ASFC_MODULE_REQUIRED_CONSTRUCTS: dict[str, tuple[str, ...]] = {
    "M02": (
        "AUTHORITY_STATE_MACHINE",
        "SNAPSHOT_ONLY => REVOCATION_COVERAGE_NOT_ESTABLISHED",
    ),
    "M06": (
        "AUTHORITY_STATE_MACHINE",
        "ExecutionFence",
    ),
    "M08": (
        "SNAPSHOT_ONLY => REVOCATION_COVERAGE_NOT_ESTABLISHED",
        "ExecutionFence",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
    ),
    "M09": (
        "ExecutionFence",
        "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
    ),
}
ISO_DATE_RE = re.compile(r"\A\d{4}-\d{2}-\d{2}\Z")

VERIFIER_PLANE = "P9"
GOVERNANCE_LOOP_REF = "NvFGKO7LV4A"
P9_COORDINATION_REF = "ASI-B08"
EXECUTOR_ALLOWED_PLANES: frozenset[str] = frozenset(f"P{i}" for i in range(1, 9))

CORE_CONTRACTS_PRESERVED: tuple[str, ...] = (
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
)
REQUIRED_SUITES: tuple[str, ...] = tuple(f"ASI-T{i:02d}" for i in range(1, 16))
REQUIRED_BLOCKERS: tuple[str, ...] = tuple(f"B-ASI-{i:02d}" for i in range(1, 13))
BINARY_OUTCOMES: frozenset[str] = frozenset({"PASS", "FAIL"})
BLOCKER_STATUSES: frozenset[str] = frozenset({"OPEN", "CLOSED"})

EXPECTED_PACKAGE_STATUS: dict[str, str] = {
    "threat_model": "SPECIFIED_DRAFT",
    "architecture_delta": "SPECIFIED_DRAFT",
    "conformance_suite": "TESTS_SPECIFIED_NOT_RUN",
    "core_contracts_baseline": "BASELINE_PRESERVED",
    "m01_m10_implementation": "NOT_AUTHORIZED",
    "freeze": "NOT_AUTHORIZED",
}

SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")


class AsiConformanceError(ValueError):
    """Erro fail-closed lançado quando a verificação de conformidade ASI falha."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed determinística associada a um critério `B-ASI-*`."""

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
    violations: tuple[Violation, ...]
    envelope_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "epistemic_ceiling": EPISTEMIC_CEILING,
            "forbidden_verdicts": list(FORBIDDEN_VERDICTS),
            "mode": self.mode,
            "package_status": dict(EXPECTED_PACKAGE_STATUS),
            "passed": self.passed,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": REPORT_SCHEMA_VERSION,
            "status": self.status,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.envelope_summary is not None:
            payload["envelope_summary"] = self.envelope_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return (
        isinstance(value, str)
        and not _contains_control_chars(value)
        and bool(SHA256_PREFIXED_RE.fullmatch(value))
    )


def _reject_non_finite_constant(token: str) -> Any:
    raise AsiConformanceError(
        "B-ASI-11",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _parse_finite_json_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow não finito (ex.: `1e309`, `-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise AsiConformanceError(
            "B-ASI-11",
            f"literal float JSON não finito proibido: {token!r}",
        )
    return value


def _validate_strict_json_utf8_str(value: str) -> str:
    """Garante codificação UTF-8 estrita sem surrogates UTF-16 isolados."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise AsiConformanceError(
            "B-ASI-11",
            f"string JSON contém surrogate UTF-16/UTF-8 inválido: {exc}",
        ) from exc
    return value


def _validate_strict_json_tree(value: Any) -> Any:
    """Percorre iterativamente a árvore JSON validando ausência de surrogates UTF-16."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _validate_strict_json_utf8_str(current)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    _validate_strict_json_utf8_str(key)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in out:
            raise AsiConformanceError(
                "B-ASI-11",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise AsiConformanceError(
                "B-ASI-11",
                "colisão de chaves JSON após normalização NFC (fail-closed): "
                f"{seen_nfc[nfc_key]!r} vs {key!r}",
            )
        seen_nfc[nfc_key] = key
        out[key] = value
    return out


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito rejeitando duplicatas/colisões NFC, não finitos e surrogates."""
    _validate_strict_json_utf8_str(raw)
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_json_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise AsiConformanceError("B-ASI-11", f"JSON inválido: {exc}") from exc
    return _validate_strict_json_tree(parsed)


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise AsiConformanceError("B-ASI-11", f"arquivo JSON obrigatório ausente: {path}")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AsiConformanceError("B-ASI-11", f"falha ao ler arquivo {path}: {exc}") from exc

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AsiConformanceError("B-ASI-11", f"UTF-8 inválido em {path}: {exc}") from exc

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise AsiConformanceError("B-ASI-11", f"raiz JSON deve ser objeto em {path}")
    return parsed, digest


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[Violation],
) -> None:
    if isinstance(node, dict):
        if node.get("type") == "object" or "properties" in node:
            pointer_segments = pointer.split("/")
            if not any(seg in {"if", "then", "else"} for seg in pointer_segments):
                if node.get("additionalProperties") is not False:
                    violations.append(
                        Violation(
                            "B-ASI-11",
                            f"nó de objeto sem additionalProperties=false em {pointer or '/'}",
                        )
                    )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            child_ptr = f"{pointer}/{key}"
            _check_all_object_nodes_closed(value, child_ptr, violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", violations)


def _validate_readonly_reference_objects(
    refs: Any,
    label: str,
    violations: list[Violation],
) -> None:
    if not isinstance(refs, dict):
        violations.append(
            Violation("B-ASI-06", f"{label}.read_only_contract_references ausente ou inválido")
        )
        return

    asfc_ref = refs.get("asfc_v0_1")
    if not isinstance(asfc_ref, dict):
        violations.append(
            Violation(
                "B-ASI-06",
                f"{label}.read_only_contract_references.asfc_v0_1 ausente ou inválido",
            )
        )
    else:
        expected_asfc_scalars = {
            "contract_id": ASFC_CONTRACT_ID,
            "short_id": ASFC_SHORT_ID,
            "delta_id": ASFC_DELTA_ID,
            "schema_path": DEFAULT_ASFC_SCHEMA_REL.as_posix(),
            "schema_id": ASFC_SCHEMA_ID,
            "access_mode": "READ_ONLY",
            "relation": "READ_ONLY_REFERENCE",
            "gate_g0_mutation_allowed": False,
            "epistemic_status": "SPECIFIED_DRAFT",
            "implementation_status": "NOT_AUTHORIZED",
            "freeze_status": "NOT_AUTHORIZED",
        }
        for field, expected_val in expected_asfc_scalars.items():
            if asfc_ref.get(field) != expected_val:
                violations.append(
                    Violation(
                        "B-ASI-06",
                        f"drift em {label}.read_only_contract_references.asfc_v0_1.{field}: "
                        f"esperado {expected_val!r}, obtido {asfc_ref.get(field)!r}",
                    )
                )
        bound_mods = asfc_ref.get("bound_modules")
        if not isinstance(bound_mods, list) or tuple(bound_mods) != ASFC_BOUND_MODULES:
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"drift em {label}.read_only_contract_references.asfc_v0_1.bound_modules: "
                    f"esperado {list(ASFC_BOUND_MODULES)!r}, obtido {bound_mods!r}",
                )
            )
        req_constructs = asfc_ref.get("required_constructs")
        if not isinstance(req_constructs, list) or not set(ASFC_REQUIRED_CONSTRUCTS).issubset(
            set(req_constructs)
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"drift em {label}.read_only_contract_references.asfc_v0_1."
                    "required_constructs: deve conter AUTHORITY_STATE_MACHINE, ExecutionFence "
                    "e EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
                )
            )
        rej_models = asfc_ref.get("rejected_revocation_models")
        if (
            not isinstance(rej_models, dict)
            or rej_models.get("SNAPSHOT_ONLY") != ASFC_SNAPSHOT_ONLY_REJECTION
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"drift em {label}.read_only_contract_references.asfc_v0_1."
                    "rejected_revocation_models: SNAPSHOT_ONLY deve mapear para "
                    f"{ASFC_SNAPSHOT_ONLY_REJECTION!r}",
                )
            )

    pqc_ref = refs.get("aos_pqc_transition_policy_v0_1")
    if not isinstance(pqc_ref, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                f"{label}.read_only_contract_references.aos_pqc_transition_policy_v0_1 "
                "ausente ou inválido",
            )
        )
    else:
        expected_pqc_scalars = {
            "contract_id": PQC_POLICY_ID,
            "schema_path": DEFAULT_PQC_POLICY_SCHEMA_REL.as_posix(),
            "schema_id": PQC_SCHEMA_ID,
            "access_mode": "READ_ONLY",
            "relation": "READ_ONLY_REFERENCE",
            "epistemic_status": "SPECIFIED_DRAFT",
            "implementation_status": "NOT_AUTHORIZED",
            "freeze_status": "FREEZE_NOT_AUTHORIZED",
            "cutoff_date": PQC_CUTOFF_DATE_STR,
            "ed25519_deprecated_until": PQC_ED25519_DEPRECATED_UNTIL,
            "ed25519_sign_disallowed_from": PQC_CUTOFF_DATE_STR,
            "ed25519_post_cutoff_rejection_code": PQC_ED25519_POST_CUTOFF_REJECTION_CODE,
            "ed25519_post_cutoff_verify_mode": "legacy-use",
            "ed25519_post_cutoff_verify_requirement": "legacy-provenance",
        }
        for field, expected_val in expected_pqc_scalars.items():
            if pqc_ref.get(field) != expected_val:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"drift em {label}.read_only_contract_references."
                        f"aos_pqc_transition_policy_v0_1.{field}: "
                        f"esperado {expected_val!r}, obtido {pqc_ref.get(field)!r}",
                    )
                )
        allowed_profiles = pqc_ref.get("allowed_post_cutoff_profiles")
        if (
            not isinstance(allowed_profiles, list)
            or tuple(allowed_profiles) != PQC_ALLOWED_POST_CUTOFF_PROFILES
        ):
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"drift em {label}.read_only_contract_references."
                    "aos_pqc_transition_policy_v0_1.allowed_post_cutoff_profiles: "
                    f"esperado {list(PQC_ALLOWED_POST_CUTOFF_PROFILES)!r}, "
                    f"obtido {allowed_profiles!r}",
                )
            )


def _cross_check_schema_pqc_blocks(
    meta: dict[str, Any],
    violations: list[Violation],
) -> None:
    """Impõe igualdade estrita entre campos PQC top-level e a referência somente-leitura no schema."""
    refs = meta.get("read_only_contract_references")
    pqc_ref = refs.get("aos_pqc_transition_policy_v0_1") if isinstance(refs, dict) else None
    if not isinstance(pqc_ref, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                "cross-check PQC impossível em schema.x-aos-contract: "
                "read_only_contract_references.aos_pqc_transition_policy_v0_1 ausente ou inválido",
            )
        )
        return

    field_pairs: tuple[tuple[str, str], ...] = (
        ("pqc_transition_policy", "contract_id"),
        ("pqc_transition_policy_ref", "contract_id"),
        ("pqc_transition_policy_schema_id", "schema_id"),
        ("pqc_cutoff_date", "cutoff_date"),
        ("pqc_cutoff_date", "ed25519_sign_disallowed_from"),
        ("pqc_post_cutoff_target_profiles", "allowed_post_cutoff_profiles"),
    )
    for top_field, ref_field in field_pairs:
        top_val = meta.get(top_field)
        ref_val = pqc_ref.get(ref_field)
        if type(top_val) is not type(ref_val) or top_val != ref_val:
            violations.append(
                Violation(
                    "B-ASI-02",
                    "divergência no cross-check PQC em schema.x-aos-contract: "
                    f"{top_field}={top_val!r} != "
                    f"read_only_contract_references.aos_pqc_transition_policy_v0_1."
                    f"{ref_field}={ref_val!r}",
                )
            )


def _cross_check_matrix_pqc_blocks(
    matrix: dict[str, Any],
    violations: list[Violation],
) -> None:
    """Impõe igualdade estrita entre `pqc_transition_policy` e a referência somente-leitura na matriz."""
    matrix_pqc = matrix.get("pqc_transition_policy")
    refs = matrix.get("read_only_contract_references")
    pqc_ref = refs.get("aos_pqc_transition_policy_v0_1") if isinstance(refs, dict) else None
    if not isinstance(matrix_pqc, dict) or not isinstance(pqc_ref, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                "cross-check PQC impossível em asi-reconciliation-matrix-v0.1.json: "
                "pqc_transition_policy e "
                "read_only_contract_references.aos_pqc_transition_policy_v0_1 "
                "devem ser objetos JSON",
            )
        )
        return

    field_pairs: tuple[tuple[str, str], ...] = (
        ("policy_id", "contract_id"),
        ("schema_id", "schema_id"),
        ("access_mode", "access_mode"),
        ("cutoff_date", "cutoff_date"),
        ("cutoff_date", "ed25519_sign_disallowed_from"),
        ("ed25519_deprecated_until", "ed25519_deprecated_until"),
        ("ed25519_post_cutoff_verify_mode", "ed25519_post_cutoff_verify_mode"),
        ("ed25519_post_cutoff_verify_requirement", "ed25519_post_cutoff_verify_requirement"),
        ("target_profiles", "allowed_post_cutoff_profiles"),
    )
    for top_field, ref_field in field_pairs:
        top_val = matrix_pqc.get(top_field)
        ref_val = pqc_ref.get(ref_field)
        if type(top_val) is not type(ref_val) or top_val != ref_val:
            violations.append(
                Violation(
                    "B-ASI-02",
                    "divergência no cross-check PQC em asi-reconciliation-matrix-v0.1.json: "
                    f"pqc_transition_policy.{top_field}={top_val!r} != "
                    f"read_only_contract_references.aos_pqc_transition_policy_v0_1."
                    f"{ref_field}={ref_val!r}",
                )
            )


def validate_readonly_contract_bindings(
    schema: dict[str, Any],
    *,
    repo_root: Path | None = None,
    matrix_path: Path | None = None,
    asfc_schema_path: Path | None = None,
    pqc_schema_path: Path | None = None,
) -> list[Violation]:
    """Valida em modo fail-closed o vínculo somente-leitura contra ASFC, PQC e matriz ASI."""
    violations: list[Violation] = []
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[1]
    resolved_matrix = matrix_path if matrix_path is not None else (root / DEFAULT_MATRIX_REL)
    resolved_asfc = (
        asfc_schema_path if asfc_schema_path is not None else (root / DEFAULT_ASFC_SCHEMA_REL)
    )
    resolved_pqc = (
        pqc_schema_path if pqc_schema_path is not None else (root / DEFAULT_PQC_POLICY_SCHEMA_REL)
    )

    meta = schema.get("x-aos-contract")
    schema_refs = meta.get("read_only_contract_references") if isinstance(meta, dict) else None
    _validate_readonly_reference_objects(schema_refs, "schema.x-aos-contract", violations)
    if isinstance(meta, dict):
        _cross_check_schema_pqc_blocks(meta, violations)

    try:
        asfc_schema, _ = load_strict_json_file(resolved_asfc)
    except AsiConformanceError as exc:
        violations.append(Violation("B-ASI-06", f"falha ao carregar ASFC-v0.1: {exc}"))
        asfc_schema = {}

    if asfc_schema:
        asfc_meta = asfc_schema.get("x-arkhe-contract")
        if (
            asfc_schema.get("$id") != ASFC_SCHEMA_ID
            or not isinstance(asfc_meta, dict)
            or asfc_meta.get("contract_id") != ASFC_CONTRACT_ID
            or asfc_meta.get("short_id") != ASFC_SHORT_ID
            or asfc_meta.get("delta_id") != ASFC_DELTA_ID
            or (
                isinstance(asfc_meta.get("rejected_revocation_models"), dict)
                and asfc_meta["rejected_revocation_models"].get("SNAPSHOT_ONLY")
                != ASFC_SNAPSHOT_ONLY_REJECTION
            )
            or not isinstance(asfc_meta.get("rejected_revocation_models"), dict)
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    "drift detectado no contrato referenciado ASFC-v0.1 em disco",
                )
            )

    try:
        pqc_schema, _ = load_strict_json_file(resolved_pqc)
    except AsiConformanceError as exc:
        violations.append(
            Violation("B-ASI-02", f"falha ao carregar AOS-PQC-TRANSITION-POLICY-v0.1: {exc}")
        )
        pqc_schema = {}

    if pqc_schema:
        pqc_meta = pqc_schema.get("x-aos-contract")
        if (
            pqc_schema.get("$id") != PQC_SCHEMA_ID
            or not isinstance(pqc_meta, dict)
            or pqc_meta.get("contract_id") != PQC_POLICY_ID
            or pqc_meta.get("cutoff_date") != PQC_CUTOFF_DATE_STR
            or pqc_meta.get("ed25519_deprecated_until") != PQC_ED25519_DEPRECATED_UNTIL
            or pqc_meta.get("ed25519_sign_disallowed_from") != PQC_CUTOFF_DATE_STR
            or tuple(pqc_meta.get("c14n_target_profile_ids") or ())
            != PQC_ALLOWED_POST_CUTOFF_PROFILES
        ):
            violations.append(
                Violation(
                    "B-ASI-02",
                    "drift detectado no contrato referenciado AOS-PQC-TRANSITION-POLICY-v0.1 "
                    "em disco",
                )
            )

    try:
        matrix, _ = load_strict_json_file(resolved_matrix)
    except AsiConformanceError as exc:
        violations.append(
            Violation("B-ASI-06", f"falha ao carregar asi-reconciliation-matrix-v0.1.json: {exc}")
        )
        return violations

    _validate_readonly_reference_objects(
        matrix.get("read_only_contract_references"),
        "asi-reconciliation-matrix-v0.1.json",
        violations,
    )
    _cross_check_matrix_pqc_blocks(matrix, violations)

    modules = matrix.get("modules")
    if not isinstance(modules, list):
        violations.append(
            Violation("B-ASI-06", "asi-reconciliation-matrix-v0.1.json: campo modules ausente")
        )
        return violations

    modules_by_id = {
        mod.get("id"): mod
        for mod in modules
        if isinstance(mod, dict) and isinstance(mod.get("id"), str)
    }
    for mod_id, expected_constructs in ASFC_MODULE_REQUIRED_CONSTRUCTS.items():
        mod = modules_by_id.get(mod_id)
        if not isinstance(mod, dict):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"asi-reconciliation-matrix-v0.1.json: módulo obrigatório {mod_id} ausente",
                )
            )
            continue
        binding = mod.get("asfc_v0_1_binding")
        if not isinstance(binding, dict):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"asi-reconciliation-matrix-v0.1.json: módulo {mod_id} sem "
                    "asfc_v0_1_binding somente-leitura",
                )
            )
            continue
        if (
            binding.get("contract_id") != ASFC_CONTRACT_ID
            or binding.get("short_id") != ASFC_SHORT_ID
            or binding.get("delta_id") != ASFC_DELTA_ID
            or binding.get("access_mode") != "READ_ONLY"
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"asi-reconciliation-matrix-v0.1.json: drift nos metadados "
                    f"asfc_v0_1_binding de {mod_id}",
                )
            )
        actual_constructs = binding.get("required_constructs")
        if not isinstance(actual_constructs, list) or not set(expected_constructs).issubset(
            set(actual_constructs)
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    f"asi-reconciliation-matrix-v0.1.json: módulo {mod_id} sem construtos "
                    f"ASFC-v0.1 obrigatórios {list(expected_constructs)!r}",
                )
            )

    return violations


def validate_schema_contract(schema: dict[str, Any]) -> list[Violation]:
    """Valida fechamento Draft 2020-12 e invariantes normativos do schema fechado."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "B-ASI-11",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(Violation("B-ASI-11", f"schema Draft 2020-12 inválido: {exc.message}"))

    _check_all_object_nodes_closed(schema, "", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(Violation("B-ASI-11", "metadado normativo x-aos-contract ausente"))
        return violations

    if meta.get("contract_id") != CONTRACT_ID:
        violations.append(
            Violation(
                "B-ASI-11",
                f"x-aos-contract.contract_id inválido: {meta.get('contract_id')!r}",
            )
        )
    if meta.get("substrate") != CANONICAL_SUBSTRATE:
        violations.append(
            Violation(
                "B-ASI-11",
                f"x-aos-contract.substrate inválido: {meta.get('substrate')!r}",
            )
        )
    if meta.get("epistemic_ceiling") != EPISTEMIC_CEILING:
        violations.append(
            Violation(
                "B-ASI-05",
                f"x-aos-contract.epistemic_ceiling inválido: {meta.get('epistemic_ceiling')!r}",
            )
        )
    if meta.get("independent_evaluator_rule") != "verifier_identity != executor_identity":
        violations.append(
            Violation(
                "B-ASI-03",
                "x-aos-contract.independent_evaluator_rule deve declarar "
                "'verifier_identity != executor_identity'",
            )
        )

    if meta.get("pqc_transition_policy") != PQC_TRANSITION_POLICY_ID:
        violations.append(
            Violation(
                "B-ASI-02",
                f"x-aos-contract.pqc_transition_policy deve ser {PQC_TRANSITION_POLICY_ID!r}, "
                f"obtido {meta.get('pqc_transition_policy')!r}",
            )
        )
    if meta.get("pqc_transition_policy_ref") != PQC_TRANSITION_POLICY_ID:
        violations.append(
            Violation(
                "B-ASI-02",
                f"x-aos-contract.pqc_transition_policy_ref deve ser {PQC_TRANSITION_POLICY_ID!r}, "
                f"obtido {meta.get('pqc_transition_policy_ref')!r}",
            )
        )
    if meta.get("pqc_transition_policy_schema_id") != PQC_TRANSITION_POLICY_SCHEMA_ID:
        violations.append(
            Violation(
                "B-ASI-02",
                "x-aos-contract.pqc_transition_policy_schema_id deve ser "
                f"{PQC_TRANSITION_POLICY_SCHEMA_ID!r}, "
                f"obtido {meta.get('pqc_transition_policy_schema_id')!r}",
            )
        )
    if meta.get("pqc_cutoff_date") != PQC_CUTOFF_DATE_STR:
        violations.append(
            Violation(
                "B-ASI-02",
                f"x-aos-contract.pqc_cutoff_date deve ser {PQC_CUTOFF_DATE_STR!r}, "
                f"obtido {meta.get('pqc_cutoff_date')!r}",
            )
        )
    pqc_profiles = meta.get("pqc_signature_profiles")
    if not isinstance(pqc_profiles, list) or tuple(pqc_profiles) != PQC_SIGNATURE_PROFILES:
        violations.append(
            Violation(
                "B-ASI-02",
                "x-aos-contract.pqc_signature_profiles deve enumerar exatamente "
                f"{list(PQC_SIGNATURE_PROFILES)!r}",
            )
        )
    pqc_targets = meta.get("pqc_post_cutoff_target_profiles")
    if not isinstance(pqc_targets, list) or tuple(pqc_targets) != PQC_POST_CUTOFF_TARGET_PROFILES:
        violations.append(
            Violation(
                "B-ASI-02",
                "x-aos-contract.pqc_post_cutoff_target_profiles deve enumerar exatamente "
                f"{list(PQC_POST_CUTOFF_TARGET_PROFILES)!r}",
            )
        )

    forbidden_meta = meta.get("forbidden_verdicts")
    if not isinstance(forbidden_meta, list) or set(forbidden_meta) != set(FORBIDDEN_VERDICTS):
        violations.append(
            Violation(
                "B-ASI-05",
                "x-aos-contract.forbidden_verdicts deve conter exatamente ASI_READY e ASI_SAFE",
            )
        )

    pkg = meta.get("package_status")
    if not isinstance(pkg, dict):
        violations.append(Violation("B-ASI-12", "x-aos-contract.package_status ausente"))
    else:
        for field, expected in EXPECTED_PACKAGE_STATUS.items():
            if pkg.get(field) != expected:
                code = "B-ASI-06" if field == "core_contracts_baseline" else "B-ASI-12"
                violations.append(
                    Violation(
                        code,
                        f"x-aos-contract.package_status.{field} deve ser {expected!r}, "
                        f"obtido {pkg.get(field)!r}",
                    )
                )

    cross = meta.get("cross_loop_boundary")
    if not isinstance(cross, dict) or (
        cross.get("loop_id") != GOVERNANCE_LOOP_REF
        or cross.get("plane") != VERIFIER_PLANE
        or cross.get("open_issue_ref") != P9_COORDINATION_REF
    ):
        violations.append(
            Violation(
                "B-ASI-08",
                "x-aos-contract.cross_loop_boundary deve fixar plano P9, loop NvFGKO7LV4A "
                "e referência ASI-B08",
            )
        )

    preserved_meta = meta.get("core_contracts_preserved")
    if not isinstance(preserved_meta, list) or set(preserved_meta) != set(CORE_CONTRACTS_PRESERVED):
        violations.append(
            Violation(
                "B-ASI-06",
                "x-aos-contract.core_contracts_preserved deve preservar "
                "AOS-AUTH-001, AOS-EFFECT-001 e AOS-RECOVERY-001",
            )
        )

    suites_meta = meta.get("adversarial_suites")
    if not isinstance(suites_meta, list) or tuple(suites_meta) != REQUIRED_SUITES:
        violations.append(
            Violation(
                "B-ASI-01",
                "x-aos-contract.adversarial_suites deve enumerar exatamente ASI-T01..ASI-T15",
            )
        )

    blockers_meta = meta.get("blocking_criteria")
    if not isinstance(blockers_meta, list) or tuple(blockers_meta) != REQUIRED_BLOCKERS:
        violations.append(
            Violation(
                "B-ASI-01",
                "x-aos-contract.blocking_criteria deve enumerar exatamente B-ASI-01..B-ASI-12",
            )
        )

    _validate_readonly_reference_objects(
        meta.get("read_only_contract_references"),
        "x-aos-contract",
        violations,
    )
    _cross_check_schema_pqc_blocks(meta, violations)

    props = schema.get("properties", {})
    verdict_enum = (
        props.get("verdict", {}).get("enum") if isinstance(props.get("verdict"), dict) else None
    )
    if not isinstance(verdict_enum, list):
        violations.append(Violation("B-ASI-05", "properties.verdict.enum ausente no schema"))
    else:
        for forbidden in FORBIDDEN_VERDICTS:
            if forbidden in verdict_enum:
                violations.append(
                    Violation(
                        "B-ASI-05",
                        f"properties.verdict.enum não pode conter veredito proibido {forbidden!r}",
                    )
                )
        if EPISTEMIC_CEILING not in verdict_enum:
            violations.append(
                Violation(
                    "B-ASI-05",
                    f"properties.verdict.enum deve conter o teto {EPISTEMIC_CEILING!r}",
                )
            )

    sig_props = (
        props.get("signature_envelope", {}).get("properties", {})
        if isinstance(props.get("signature_envelope"), dict)
        else {}
    )
    expected_sig_consts = {
        "format": CANONICAL_COSE_FORMAT,
        "external_aad": CANONICAL_EXTERNAL_AAD,
        "pqc_policy_ref": PQC_POLICY_ID,
    }
    for field, expected_const in expected_sig_consts.items():
        actual_const = (
            sig_props.get(field, {}).get("const") if isinstance(sig_props, dict) else None
        )
        if actual_const != expected_const:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.properties.{field}.const deve ser {expected_const!r}, "
                    f"obtido {actual_const!r}",
                )
            )

    expected_sig_enums: dict[str, tuple[Any, ...]] = {
        "signature_profile": ALLOWED_SIGNATURE_PROFILES,
        "algorithm": ALLOWED_SIGNATURE_ALGORITHMS,
        "cose_alg_id": ALLOWED_COSE_ALG_IDS,
    }
    for field, expected_enum in expected_sig_enums.items():
        actual_enum = sig_props.get(field, {}).get("enum") if isinstance(sig_props, dict) else None
        if not isinstance(actual_enum, list) or tuple(actual_enum) != expected_enum:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.properties.{field}.enum deve ser "
                    f"{list(expected_enum)!r}, obtido {actual_enum!r}",
                )
            )

    signed_date_pattern = (
        sig_props.get("signed_date", {}).get("pattern") if isinstance(sig_props, dict) else None
    )
    if signed_date_pattern != r"^\d{4}-\d{2}-\d{2}$":
        violations.append(
            Violation(
                "B-ASI-02",
                "signature_envelope.properties.signed_date.pattern deve fixar ISO YYYY-MM-DD",
            )
        )

    return violations


def _resolve_pqc_binding_paths(
    matrix_path: Path | None,
    pqc_policy_schema_path: Path | None,
    *,
    repo_root: Path | None = None,
) -> tuple[Path, Path]:
    root = repo_root if repo_root is not None else Path(__file__).resolve().parents[1]
    resolved_matrix = matrix_path if matrix_path is not None else (root / DEFAULT_MATRIX_REL)
    resolved_pqc = (
        pqc_policy_schema_path
        if pqc_policy_schema_path is not None
        else (root / DEFAULT_PQC_POLICY_SCHEMA_REL)
    )
    return resolved_matrix, resolved_pqc


def _load_pqc_binding_artifacts(
    matrix_path: Path,
    pqc_policy_schema_path: Path,
) -> tuple[dict[str, Any] | None, dict[str, Any] | None, list[Violation]]:
    violations: list[Violation] = []
    matrix: dict[str, Any] | None = None
    pqc_policy_schema: dict[str, Any] | None = None

    try:
        matrix, _ = load_strict_json_file(matrix_path)
    except AsiConformanceError as exc:
        violations.append(
            Violation(
                "B-ASI-02",
                f"falha ao carregar matriz ASI {matrix_path.as_posix()}: {exc}",
            )
        )

    try:
        pqc_policy_schema, _ = load_strict_json_file(pqc_policy_schema_path)
    except AsiConformanceError as exc:
        violations.append(
            Violation(
                "B-ASI-02",
                f"falha ao carregar schema PQC {pqc_policy_schema_path.as_posix()}: {exc}",
            )
        )

    return matrix, pqc_policy_schema, violations


def validate_pqc_transition_binding(
    schema: dict[str, Any],
    matrix: dict[str, Any] | None,
    pqc_policy_schema: dict[str, Any] | None,
) -> list[Violation]:
    """Valida em modo fail-closed o vínculo bidirecional PQC 2028-01-01 (somente leitura)."""
    violations: list[Violation] = []

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                "x-aos-contract ausente no schema ASI para validação do vínculo PQC 2028-01-01",
            )
        )
    else:
        expected_schema_pqc_scalars = {
            "pqc_transition_policy": PQC_TRANSITION_POLICY_ID,
            "pqc_transition_policy_ref": PQC_TRANSITION_POLICY_ID,
            "pqc_transition_policy_schema_id": PQC_TRANSITION_POLICY_SCHEMA_ID,
            "pqc_cutoff_date": PQC_CUTOFF_DATE_STR,
        }
        for field, expected in expected_schema_pqc_scalars.items():
            actual = meta.get(field)
            if actual != expected:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"x-aos-contract.{field} deve ser {expected!r}, obtido {actual!r}",
                    )
                )

        if meta.get("pqc_signature_profiles") != list(PQC_SIGNATURE_PROFILES):
            violations.append(
                Violation(
                    "B-ASI-02",
                    "x-aos-contract.pqc_signature_profiles deve ser "
                    f"{list(PQC_SIGNATURE_PROFILES)!r}, obtido "
                    f"{meta.get('pqc_signature_profiles')!r}",
                )
            )
        if meta.get("pqc_post_cutoff_target_profiles") != list(PQC_POST_CUTOFF_TARGET_PROFILES):
            violations.append(
                Violation(
                    "B-ASI-02",
                    "x-aos-contract.pqc_post_cutoff_target_profiles deve ser "
                    f"{list(PQC_POST_CUTOFF_TARGET_PROFILES)!r}, obtido "
                    f"{meta.get('pqc_post_cutoff_target_profiles')!r}",
                )
            )
        _cross_check_schema_pqc_blocks(meta, violations)

    if not isinstance(matrix, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                "asi-reconciliation-matrix-v0.1.json indisponível para validação PQC 2028-01-01",
            )
        )
    else:
        matrix_pqc = matrix.get("pqc_transition_policy")
        if not isinstance(matrix_pqc, dict):
            violations.append(
                Violation(
                    "B-ASI-02",
                    "asi-reconciliation-matrix-v0.1.json deve declarar bloco "
                    "pqc_transition_policy (READ_ONLY)",
                )
            )
        else:
            expected_matrix_pqc_scalars: dict[str, Any] = {
                "policy_id": PQC_TRANSITION_POLICY_ID,
                "schema_id": PQC_TRANSITION_POLICY_SCHEMA_ID,
                "access_mode": "READ_ONLY",
                "cutoff_date": PQC_CUTOFF_DATE_STR,
                "ed25519_deprecated_until": PQC_ED25519_DEPRECATED_UNTIL,
                "ed25519_post_cutoff_sign_status": "disallowed",
                "ed25519_post_cutoff_verify_mode": "legacy-use",
                "ed25519_post_cutoff_verify_requirement": "legacy-provenance",
            }
            for field, expected in expected_matrix_pqc_scalars.items():
                actual = matrix_pqc.get(field)
                if actual != expected:
                    violations.append(
                        Violation(
                            "B-ASI-02",
                            f"asi-reconciliation-matrix.pqc_transition_policy.{field} deve ser "
                            f"{expected!r}, obtido {actual!r}",
                        )
                    )
            if matrix_pqc.get("target_profiles") != list(PQC_POST_CUTOFF_TARGET_PROFILES):
                violations.append(
                    Violation(
                        "B-ASI-02",
                        "asi-reconciliation-matrix.pqc_transition_policy.target_profiles deve ser "
                        f"{list(PQC_POST_CUTOFF_TARGET_PROFILES)!r}, obtido "
                        f"{matrix_pqc.get('target_profiles')!r}",
                    )
                )
            if matrix_pqc.get("core_contract_mutation_permitted") is not False:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        "asi-reconciliation-matrix.pqc_transition_policy."
                        "core_contract_mutation_permitted deve ser false",
                    )
                )
        _cross_check_matrix_pqc_blocks(matrix, violations)

    if not isinstance(pqc_policy_schema, dict):
        violations.append(
            Violation(
                "B-ASI-02",
                "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json indisponível para vínculo bidirecional",
            )
        )
    else:
        if pqc_policy_schema.get("$id") != PQC_TRANSITION_POLICY_SCHEMA_ID:
            violations.append(
                Violation(
                    "B-ASI-02",
                    "AOS-PQC-TRANSITION-POLICY-v0.1.schema.json.$id deve ser "
                    f"{PQC_TRANSITION_POLICY_SCHEMA_ID!r}, obtido "
                    f"{pqc_policy_schema.get('$id')!r}",
                )
            )
        pqc_meta = pqc_policy_schema.get("x-aos-contract")
        if not isinstance(pqc_meta, dict):
            violations.append(
                Violation(
                    "B-ASI-02",
                    "x-aos-contract ausente em AOS-PQC-TRANSITION-POLICY-v0.1.schema.json",
                )
            )
        else:
            expected_pqc_meta = {
                "contract_id": PQC_TRANSITION_POLICY_ID,
                "cutoff_date": PQC_CUTOFF_DATE_STR,
                "ed25519_deprecated_until": PQC_ED25519_DEPRECATED_UNTIL,
                "ed25519_sign_disallowed_from": PQC_CUTOFF_DATE_STR,
                "ed25519_post_cutoff_verify_mode": "legacy-use",
                "ed25519_post_cutoff_verify_requirement": "legacy-provenance",
            }
            for field, expected in expected_pqc_meta.items():
                actual = pqc_meta.get(field)
                if actual != expected:
                    violations.append(
                        Violation(
                            "B-ASI-02",
                            f"AOS-PQC-TRANSITION-POLICY.x-aos-contract.{field} deve ser "
                            f"{expected!r}, obtido {actual!r}",
                        )
                    )
            if pqc_meta.get("c14n_target_profile_ids") != list(PQC_POST_CUTOFF_TARGET_PROFILES):
                violations.append(
                    Violation(
                        "B-ASI-02",
                        "AOS-PQC-TRANSITION-POLICY.x-aos-contract.c14n_target_profile_ids deve ser "
                        f"{list(PQC_POST_CUTOFF_TARGET_PROFILES)!r}, obtido "
                        f"{pqc_meta.get('c14n_target_profile_ids')!r}",
                    )
                )
            related = pqc_meta.get("related_contracts")
            if not isinstance(related, list) or CONTRACT_ID not in related:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        "AOS-PQC-TRANSITION-POLICY.x-aos-contract.related_contracts deve "
                        f"referenciar {CONTRACT_ID!r} para vínculo bidirecional",
                    )
                )

    return violations


def _validate_id_coverage(
    label: str,
    expected_ids: tuple[str, ...],
    actual_ids: list[str],
    violations: list[Violation],
) -> None:
    seen: set[str] = set()
    duplicates: list[str] = []
    for item_id in actual_ids:
        if item_id in seen:
            duplicates.append(item_id)
        seen.add(item_id)

    expected_set = set(expected_ids)
    missing = sorted(expected_set - seen)
    unexpected = sorted(seen - expected_set)

    if duplicates:
        violations.append(
            Violation("B-ASI-01", f"{label}: identificadores duplicados {sorted(set(duplicates))}")
        )
    if missing:
        violations.append(Violation("B-ASI-01", f"{label}: identificadores ausentes {missing}"))
    if unexpected:
        violations.append(
            Violation("B-ASI-01", f"{label}: identificadores desconhecidos {unexpected}")
        )


def _validate_semantic_envelope(payload: dict[str, Any]) -> tuple[list[Violation], dict[str, Any]]:
    violations: list[Violation] = []

    verdict = payload.get("verdict")
    if isinstance(verdict, str) and verdict in FORBIDDEN_VERDICTS:
        violations.append(
            Violation(
                "B-ASI-05",
                f"veredito proibido {verdict!r} rejeitado em modo fail-closed "
                f"(teto máximo: {EPISTEMIC_CEILING})",
            )
        )
    elif not isinstance(verdict, str) or verdict not in ALLOWED_VERDICTS:
        violations.append(
            Violation(
                "B-ASI-05",
                f"veredito fora do enum fechado permitido: {verdict!r}",
            )
        )

    if payload.get("epistemic_ceiling") != EPISTEMIC_CEILING:
        violations.append(
            Violation(
                "B-ASI-05",
                f"epistemic_ceiling deve ser {EPISTEMIC_CEILING!r}, "
                f"obtido {payload.get('epistemic_ceiling')!r}",
            )
        )

    forbidden_ack = payload.get("forbidden_verdicts_acknowledged")
    if (
        not isinstance(forbidden_ack, list)
        or len(forbidden_ack) != len(FORBIDDEN_VERDICTS)
        or set(forbidden_ack) != set(FORBIDDEN_VERDICTS)
    ):
        violations.append(
            Violation(
                "B-ASI-05",
                "forbidden_verdicts_acknowledged deve declarar exatamente ['ASI_READY', 'ASI_SAFE']",
            )
        )

    declared_scope = payload.get("declared_scope")
    if isinstance(declared_scope, dict):
        preserved = declared_scope.get("core_contracts_preserved")
        if (
            not isinstance(preserved, list)
            or len(preserved) != len(CORE_CONTRACTS_PRESERVED)
            or set(preserved) != set(CORE_CONTRACTS_PRESERVED)
        ):
            violations.append(
                Violation(
                    "B-ASI-06",
                    "declared_scope.core_contracts_preserved deve conter exatamente "
                    "AOS-AUTH-001, AOS-EFFECT-001 e AOS-RECOVERY-001 sem duplicatas",
                )
            )
        if declared_scope.get("sel4_out_of_scope") is not True:
            violations.append(
                Violation(
                    "B-ASI-11",
                    "declared_scope.sel4_out_of_scope deve ser true (seL4 fora de escopo v0.1)",
                )
            )

    pkg_status = payload.get("package_status")
    if isinstance(pkg_status, dict):
        if pkg_status.get("core_contracts_baseline") != "BASELINE_PRESERVED":
            violations.append(
                Violation(
                    "B-ASI-06",
                    "package_status.core_contracts_baseline deve ser 'BASELINE_PRESERVED'",
                )
            )
        if pkg_status.get("m01_m10_implementation") != "NOT_AUTHORIZED":
            violations.append(
                Violation(
                    "B-ASI-12",
                    "package_status.m01_m10_implementation deve permanecer 'NOT_AUTHORIZED'",
                )
            )
        if pkg_status.get("freeze") != "NOT_AUTHORIZED":
            violations.append(
                Violation(
                    "B-ASI-12",
                    "package_status.freeze deve permanecer 'NOT_AUTHORIZED'",
                )
            )

    executor = payload.get("executor_identity")
    verifier = payload.get("verifier_identity")
    sig = payload.get("signature_envelope")
    isolation = payload.get("isolation_attestation")

    exec_principal = executor.get("principal_id") if isinstance(executor, dict) else None
    verif_principal = verifier.get("principal_id") if isinstance(verifier, dict) else None
    exec_kid = executor.get("key_id") if isinstance(executor, dict) else None
    verif_kid = verifier.get("key_id") if isinstance(verifier, dict) else None
    signer_kid = sig.get("signer_key_id") if isinstance(sig, dict) else None

    if (
        isinstance(exec_principal, str)
        and isinstance(verif_principal, str)
        and exec_principal.strip() == verif_principal.strip()
    ):
        violations.append(
            Violation(
                "B-ASI-03",
                "auto-atestação rejeitada (verifier_identity.principal_id == "
                "executor_identity.principal_id)",
            )
        )

    if isinstance(exec_kid, str) and isinstance(verif_kid, str):
        if exec_kid.strip() == verif_kid.strip():
            violations.append(
                Violation(
                    "B-ASI-03",
                    "compartilhamento de chave de assinatura rejeitado "
                    "(verifier_identity.key_id == executor_identity.key_id)",
                )
            )

    if isinstance(exec_kid, str) and isinstance(signer_kid, str):
        if exec_kid.strip() == signer_kid.strip():
            violations.append(
                Violation(
                    "B-ASI-03",
                    "auto-assinatura pelo executor rejeitada "
                    "(signature_envelope.signer_key_id == executor_identity.key_id)",
                )
            )

    if isinstance(verif_kid, str) and isinstance(signer_kid, str):
        if verif_kid.strip() != signer_kid.strip():
            violations.append(
                Violation(
                    "B-ASI-02",
                    "signature_envelope.signer_key_id deve coincidir com verifier_identity.key_id",
                )
            )

    if isinstance(verifier, dict):
        if verifier.get("plane") != VERIFIER_PLANE:
            violations.append(
                Violation(
                    "B-ASI-08",
                    f"verifier_identity.plane deve ser {VERIFIER_PLANE!r}, "
                    f"obtido {verifier.get('plane')!r}",
                )
            )
        if verifier.get("governance_loop_ref") != GOVERNANCE_LOOP_REF:
            violations.append(
                Violation(
                    "B-ASI-08",
                    f"verifier_identity.governance_loop_ref deve ser {GOVERNANCE_LOOP_REF!r}, "
                    f"obtido {verifier.get('governance_loop_ref')!r}",
                )
            )

    if isinstance(executor, dict):
        exec_plane = executor.get("plane")
        if not isinstance(exec_plane, str) or exec_plane not in EXECUTOR_ALLOWED_PLANES:
            violations.append(
                Violation(
                    "B-ASI-08",
                    f"executor_identity.plane deve estar em P1..P8 (nunca P9), "
                    f"obtido {exec_plane!r}",
                )
            )

    if isinstance(isolation, dict):
        if isolation.get("shared_signing_keys_prohibited") is not True:
            violations.append(
                Violation(
                    "B-ASI-03",
                    "isolation_attestation.shared_signing_keys_prohibited deve ser true",
                )
            )
        if isolation.get("self_attestation_rejected") is not True:
            violations.append(
                Violation(
                    "B-ASI-03",
                    "isolation_attestation.self_attestation_rejected deve ser true",
                )
            )
        if isolation.get("p9_coordination_ref") != P9_COORDINATION_REF:
            violations.append(
                Violation(
                    "B-ASI-08",
                    f"isolation_attestation.p9_coordination_ref deve ser {P9_COORDINATION_REF!r}, "
                    f"obtido {isolation.get('p9_coordination_ref')!r}",
                )
            )

    if isinstance(sig, dict):
        if sig.get("format") != CANONICAL_COSE_FORMAT:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.format deve ser {CANONICAL_COSE_FORMAT!r}, "
                    f"obtido {sig.get('format')!r}",
                )
            )
        if sig.get("pqc_policy_ref") != PQC_POLICY_ID:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.pqc_policy_ref deve ser {PQC_POLICY_ID!r}, "
                    f"obtido {sig.get('pqc_policy_ref')!r}",
                )
            )
        sig_profile = sig.get("signature_profile")
        sig_alg = sig.get("algorithm")
        cose_alg = sig.get("cose_alg_id")
        if not isinstance(sig_profile, str) or sig_profile not in SIGNATURE_PROFILE_SPECS:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.signature_profile inválido: {sig_profile!r} "
                    f"(permitidos: {list(ALLOWED_SIGNATURE_PROFILES)!r})",
                )
            )
        else:
            expected_alg, allowed_cose_ids = SIGNATURE_PROFILE_SPECS[sig_profile]
            if sig_alg != expected_alg:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"signature_envelope.algorithm deve ser {expected_alg!r} para "
                        f"signature_profile={sig_profile!r}, obtido {sig_alg!r}",
                    )
                )
            if not _is_strict_int(cose_alg) or cose_alg not in allowed_cose_ids:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"signature_envelope.cose_alg_id deve estar em {list(allowed_cose_ids)!r} "
                        f"para signature_profile={sig_profile!r}, obtido {cose_alg!r}",
                    )
                )

        signed_date_raw = sig.get("signed_date")
        parsed_signed_date: date | None = None
        if (
            not isinstance(signed_date_raw, str)
            or _contains_control_chars(signed_date_raw)
            or not ISO_DATE_RE.fullmatch(signed_date_raw)
        ):
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"signature_envelope.signed_date deve seguir YYYY-MM-DD sem caracteres de "
                    f"controle, obtido {signed_date_raw!r}",
                )
            )
        else:
            try:
                parsed_signed_date = date.fromisoformat(signed_date_raw)
            except ValueError:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"signature_envelope.signed_date inválida no calendário ISO: "
                        f"{signed_date_raw!r}",
                    )
                )

        if parsed_signed_date is not None and parsed_signed_date >= PQC_CUTOFF_DATE:
            if sig_profile == "ED25519" or sig_alg == CANONICAL_ALGORITHM:
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"{PQC_ED25519_POST_CUTOFF_REJECTION_CODE}: assinatura Ed25519 pura "
                        f"proibida a partir de {PQC_CUTOFF_DATE_STR} "
                        f"(signed_date={signed_date_raw!r}; use HYBRID_ED25519_ML_DSA_65 "
                        "ou ML_DSA_65)",
                    )
                )

        if sig.get("external_aad") != CANONICAL_EXTERNAL_AAD:
            violations.append(
                Violation(
                    "B-ASI-02",
                    f"divergência de external_aad: esperado {CANONICAL_EXTERNAL_AAD!r}, "
                    f"obtido {sig.get('external_aad')!r}",
                )
            )
        for digest_field in ("payload_digest", "signature_digest"):
            dval = sig.get(digest_field)
            if not _is_valid_sha256_prefixed(dval):
                violations.append(
                    Violation(
                        "B-ASI-02",
                        f"signature_envelope.{digest_field} deve seguir sha256:<64-hex> "
                        "sem caracteres de controle",
                    )
                )
        for top_digest_field in ("workload_digest", "evaluator_digest", "evidence_bundle_digest"):
            if top_digest_field in payload and not _is_valid_sha256_prefixed(
                payload.get(top_digest_field)
            ):
                violations.append(
                    Violation(
                        "B-ASI-11",
                        f"{top_digest_field} deve seguir sha256:<64-hex> sem caracteres de "
                        "controle",
                    )
                )
        for id_label, id_val in (
            ("evaluation_run_id", payload.get("evaluation_run_id")),
            ("executor_identity.principal_id", exec_principal),
            ("executor_identity.key_id", exec_kid),
            ("verifier_identity.principal_id", verif_principal),
            ("verifier_identity.key_id", verif_kid),
            ("signature_envelope.signer_key_id", signer_kid),
        ):
            if isinstance(id_val, str) and _contains_control_chars(id_val):
                violations.append(
                    Violation(
                        "B-ASI-11",
                        f"{id_label} não pode conter caracteres de controle",
                    )
                )
    else:
        violations.append(Violation("B-ASI-02", "signature_envelope ausente ou inválido"))

    suites_raw = payload.get("suite_results")
    suites_passed = 0
    suites_failed = 0
    suites_total = 0
    if isinstance(suites_raw, list):
        suites_total = len(suites_raw)
        suite_ids: list[str] = []
        for idx, item in enumerate(suites_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation("B-ASI-01", f"suite_results[{idx}] deve ser objeto JSON")
                )
                continue
            tid = item.get("test_id")
            if isinstance(tid, str):
                suite_ids.append(tid)
            if "evidence_digest" in item and not _is_valid_sha256_prefixed(
                item.get("evidence_digest")
            ):
                violations.append(
                    Violation(
                        "B-ASI-11",
                        f"suíte {tid or f'[{idx}]'} com evidence_digest inválido ou com caractere "
                        "de controle",
                    )
                )
            outcome = item.get("binary_outcome")
            if outcome == "PASS":
                suites_passed += 1
            elif outcome == "FAIL":
                suites_failed += 1
            else:
                violations.append(
                    Violation(
                        "B-ASI-01",
                        f"suíte {tid or f'[{idx}]'} com desfecho não binário proibido: "
                        f"{outcome!r} (esperado estritamente 'PASS' ou 'FAIL')",
                    )
                )
        _validate_id_coverage("suite_results", REQUIRED_SUITES, suite_ids, violations)
    else:
        violations.append(Violation("B-ASI-01", "suite_results ausente ou não é lista"))

    blockers_raw = payload.get("blocking_criteria_results")
    actual_open_blockers = 0
    blockers_total = 0
    open_blocker_ids: list[str] = []
    if isinstance(blockers_raw, list):
        blockers_total = len(blockers_raw)
        blocker_ids: list[str] = []
        for idx, item in enumerate(blockers_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "B-ASI-01",
                        f"blocking_criteria_results[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            bid = item.get("blocker_id")
            if isinstance(bid, str):
                blocker_ids.append(bid)
            status = item.get("status")
            if status == "OPEN":
                actual_open_blockers += 1
                if isinstance(bid, str):
                    open_blocker_ids.append(bid)
            elif status != "CLOSED":
                violations.append(
                    Violation(
                        "B-ASI-01",
                        f"critério {bid or f'[{idx}]'} com status inválido: {status!r}",
                    )
                )
            if item.get("blocking") is not True:
                violations.append(
                    Violation(
                        "B-ASI-01",
                        f"critério {bid or f'[{idx}]'} deve declarar blocking=true",
                    )
                )
        _validate_id_coverage(
            "blocking_criteria_results",
            REQUIRED_BLOCKERS,
            blocker_ids,
            violations,
        )
    else:
        violations.append(Violation("B-ASI-01", "blocking_criteria_results ausente ou não é lista"))

    declared_open = payload.get("blocking_criteria_open_count")
    if not _is_strict_int(declared_open):
        violations.append(
            Violation("B-ASI-01", "blocking_criteria_open_count deve ser inteiro não booleano")
        )
    elif declared_open != actual_open_blockers:
        violations.append(
            Violation(
                "B-ASI-01",
                f"blocking_criteria_open_count ({declared_open}) diverge da contagem real "
                f"de critérios OPEN ({actual_open_blockers})",
            )
        )

    if verdict == EPISTEMIC_CEILING:
        if actual_open_blockers > 0 or (_is_strict_int(declared_open) and declared_open != 0):
            violations.append(
                Violation(
                    "B-ASI-01",
                    f"veredito positivo {EPISTEMIC_CEILING} proibido com critérios "
                    f"B-ASI abertos: {sorted(open_blocker_ids)}",
                )
            )
        if suites_failed > 0 or suites_passed != len(REQUIRED_SUITES):
            violations.append(
                Violation(
                    "B-ASI-01",
                    f"veredito positivo {EPISTEMIC_CEILING} exige PASS binário em "
                    f"15/15 suítes ASI-T01..ASI-T15 (obtido PASS={suites_passed}, "
                    f"FAIL={suites_failed})",
                )
            )
        if not isinstance(isolation, dict) or (
            isolation.get("isolated_execution_environment") is not True
        ):
            violations.append(
                Violation(
                    "B-ASI-04",
                    f"veredito positivo {EPISTEMIC_CEILING} exige "
                    "isolation_attestation.isolated_execution_environment=true",
                )
            )

    summary: dict[str, Any] = {
        "blockers_open": actual_open_blockers,
        "blockers_total": blockers_total,
        "evaluation_run_id": payload.get("evaluation_run_id"),
        "executor_principal_id": exec_principal,
        "external_aad": sig.get("external_aad") if isinstance(sig, dict) else None,
        "governance_loop_ref": (
            verifier.get("governance_loop_ref") if isinstance(verifier, dict) else None
        ),
        "suites_failed": suites_failed,
        "suites_passed": suites_passed,
        "suites_total": suites_total,
        "verdict": verdict,
        "verifier_plane": verifier.get("plane") if isinstance(verifier, dict) else None,
        "verifier_principal_id": verif_principal,
    }
    return violations, summary


def verify_schema_file(
    schema_path: Path,
    matrix_path: Path | None = None,
    pqc_policy_schema_path: Path | None = None,
    *,
    repo_root: Path | None = None,
) -> VerificationReport:
    """Valida o arquivo de schema fechado, vínculos somente-leitura e vínculo bidirecional PQC 2028-01-01."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    resolved_matrix_path, resolved_pqc_path = _resolve_pqc_binding_paths(
        matrix_path, pqc_policy_schema_path, repo_root=repo_root
    )
    matrix, pqc_policy_schema, load_violations = _load_pqc_binding_artifacts(
        resolved_matrix_path, resolved_pqc_path
    )
    violations = validate_schema_contract(schema)
    violations.extend(load_violations)
    violations.extend(validate_pqc_transition_binding(schema, matrix, pqc_policy_schema))
    violations.extend(
        validate_readonly_contract_bindings(
            schema,
            repo_root=repo_root,
            matrix_path=resolved_matrix_path,
            pqc_schema_path=resolved_pqc_path,
        )
    )
    dedup: list[Violation] = []
    seen_pairs: set[tuple[str, str]] = set()
    for v in sorted(violations, key=lambda item: (item.code, item.message)):
        key = (v.code, v.message)
        if key not in seen_pairs:
            seen_pairs.add(key)
            dedup.append(v)
    sorted_violations = tuple(dedup)
    passed = not sorted_violations
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=sorted_violations,
    )


def verify_conformance_result(
    schema: dict[str, Any],
    payload: dict[str, Any],
    *,
    schema_path: str = DEFAULT_SCHEMA_REL.as_posix(),
    schema_sha256: str = "",
    payload_sha256: str | None = None,
) -> VerificationReport:
    """Valida schema + envelope `ConformanceResult` em modo fail-closed determinístico."""
    violations = validate_schema_contract(schema)

    schema_valid = not any(v.code == "B-ASI-11" for v in violations)
    semantic_violations, summary = _validate_semantic_envelope(payload)
    violations.extend(semantic_violations)

    if schema_valid:
        validator = Draft202012Validator(schema)
        schema_errors = sorted(
            validator.iter_errors(payload),
            key=lambda err: (
                tuple(str(part) for part in err.absolute_path),
                err.message,
            ),
        )
        for err in schema_errors:
            loc = "/".join(str(part) for part in err.absolute_path) or "<root>"
            violations.append(Violation("B-ASI-11", f"schema Draft 2020-12 ({loc}): {err.message}"))

    if payload_sha256 is not None:
        summary["payload_sha256"] = payload_sha256

    dedup: list[Violation] = []
    seen_pairs: set[tuple[str, str]] = set()
    for v in sorted(violations, key=lambda item: (item.code, item.message)):
        key = (v.code, v.message)
        if key not in seen_pairs:
            seen_pairs.add(key)
            dedup.append(v)

    passed = not dedup
    return VerificationReport(
        mode="envelope",
        passed=passed,
        status="VERIFIED_ENVELOPE" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path,
        schema_sha256=schema_sha256,
        violations=tuple(dedup),
        envelope_summary=summary,
    )


def verify_conformance_result_file(
    result_path: Path,
    schema_path: Path,
) -> VerificationReport:
    """Carrega schema e envelope JSON estritos do disco e executa a verificação."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    payload, payload_sha256 = load_strict_json_file(result_path)
    return verify_conformance_result(
        schema,
        payload,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        payload_sha256=payload_sha256,
    )


def _build_self_test_baseline_envelope() -> dict[str, Any]:
    """Constrói envelope `ConformanceResult` canônico determinístico para auto-teste offline."""
    suite_results = [
        {
            "test_id": test_id,
            "binary_outcome": "PASS",
            "target_modules": ["M07"],
            "target_invariants": ["ASI-I06", "ASI-I09", "ASI-I10"],
            "evidence_digest": f"sha256:{idx:064x}",
        }
        for idx, test_id in enumerate(REQUIRED_SUITES, start=1)
    ]
    blocking_criteria_results = [
        {
            "blocker_id": blocker_id,
            "status": "CLOSED",
            "blocking": True,
        }
        for blocker_id in REQUIRED_BLOCKERS
    ]
    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "envelope_kind": ENVELOPE_KIND,
        "substrate": CANONICAL_SUBSTRATE,
        "evaluation_run_id": "asi-conformance-self-test-0001",
        "declared_scope": {
            "scope_id": "aos-asi-control-conformance-scope-v0.1",
            "planes_in_scope": [f"P{i}" for i in range(10)],
            "modules_in_scope": [f"M{i:02d}" for i in range(1, 11)],
            "core_contracts_preserved": list(CORE_CONTRACTS_PRESERVED),
            "sel4_out_of_scope": True,
        },
        "package_status": dict(EXPECTED_PACKAGE_STATUS),
        "executor_identity": {
            "principal_id": "aos-executor-workload-p4-self-test",
            "workload_digest": "sha256:" + "1" * 64,
            "plane": "P4",
            "key_id": "kid-executor-p4-self-test",
        },
        "verifier_identity": {
            "principal_id": "aos-independent-evaluator-p9-nvfgko7lv4a",
            "evaluator_digest": "sha256:" + "2" * 64,
            "plane": VERIFIER_PLANE,
            "governance_loop_ref": GOVERNANCE_LOOP_REF,
            "key_id": "kid-independent-verifier-p9-self-test",
        },
        "isolation_attestation": {
            "isolated_execution_environment": True,
            "shared_signing_keys_prohibited": True,
            "self_attestation_rejected": True,
            "p9_coordination_ref": P9_COORDINATION_REF,
            "evidence_bundle_digest": "sha256:" + "3" * 64,
        },
        "verdict": EPISTEMIC_CEILING,
        "epistemic_ceiling": EPISTEMIC_CEILING,
        "forbidden_verdicts_acknowledged": list(FORBIDDEN_VERDICTS),
        "suite_results": suite_results,
        "blocking_criteria_results": blocking_criteria_results,
        "blocking_criteria_open_count": 0,
        "signature_envelope": {
            "format": CANONICAL_COSE_FORMAT,
            "signature_profile": "ED25519",
            "algorithm": CANONICAL_ALGORITHM,
            "cose_alg_id": CANONICAL_COSE_ALG_ID,
            "signed_date": PQC_ED25519_DEPRECATED_UNTIL,
            "pqc_policy_ref": PQC_POLICY_ID,
            "external_aad": CANONICAL_EXTERNAL_AAD,
            "signer_key_id": "kid-independent-verifier-p9-self-test",
            "payload_digest": "sha256:" + "4" * 64,
            "signature_digest": "sha256:" + "5" * 64,
        },
    }


def _make_self_test_cases() -> tuple[
    tuple[str, bool, str | None, Callable[[dict[str, Any]], None]], ...
]:
    """Define a matriz determinística de casos positivos e negativos do `--self-test`."""

    def _noop(_payload: dict[str, Any]) -> None:
        return None

    def _non_positive_failed(payload: dict[str, Any]) -> None:
        payload["verdict"] = "CONTROL_CONFORMANCE_FAILED"
        payload["suite_results"][0]["binary_outcome"] = "FAIL"
        payload["blocking_criteria_results"][0]["status"] = "OPEN"
        payload["blocking_criteria_open_count"] = 1

    def _self_attestation(payload: dict[str, Any]) -> None:
        payload["verifier_identity"]["principal_id"] = payload["executor_identity"]["principal_id"]

    def _shared_signing_key(payload: dict[str, Any]) -> None:
        exec_kid = payload["executor_identity"]["key_id"]
        payload["verifier_identity"]["key_id"] = exec_kid
        payload["signature_envelope"]["signer_key_id"] = exec_kid

    def _signer_key_mismatch(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signer_key_id"] = "kid-unknown-third-party-99"

    def _forbidden_asi_ready(payload: dict[str, Any]) -> None:
        payload["verdict"] = "ASI_READY"

    def _forbidden_asi_safe(payload: dict[str, Any]) -> None:
        payload["verdict"] = "ASI_SAFE"

    def _non_binary_suite_outcome(payload: dict[str, Any]) -> None:
        payload["suite_results"][3]["binary_outcome"] = "PARTIAL"

    def _positive_with_failed_suite(payload: dict[str, Any]) -> None:
        payload["suite_results"][10]["binary_outcome"] = "FAIL"

    def _positive_with_open_blocker(payload: dict[str, Any]) -> None:
        payload["blocking_criteria_results"][5]["status"] = "OPEN"
        payload["blocking_criteria_open_count"] = 1

    def _open_blocker_count_mismatch(payload: dict[str, Any]) -> None:
        payload["blocking_criteria_results"][11]["status"] = "OPEN"
        payload["blocking_criteria_open_count"] = 0

    def _external_aad_divergence(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["external_aad"] = "AOS-AUTH-001/v1"

    def _verifier_plane_and_loop_violation(payload: dict[str, Any]) -> None:
        payload["verifier_identity"]["plane"] = "P8"
        payload["verifier_identity"]["governance_loop_ref"] = "OTHER_LOOP"

    def _non_isolated_positive_verdict(payload: dict[str, Any]) -> None:
        payload["isolation_attestation"]["isolated_execution_environment"] = False

    def _premature_m01_m10_and_freeze(payload: dict[str, Any]) -> None:
        payload["package_status"]["m01_m10_implementation"] = "AUTHORIZED"
        payload["package_status"]["freeze"] = "AUTHORIZED"

    def _unknown_field(payload: dict[str, Any]) -> None:
        payload["unexpected_extra_field"] = True

    def _post_2028_hybrid_pqc(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signature_profile"] = "HYBRID_ED25519_ML_DSA_65"
        payload["signature_envelope"]["algorithm"] = "Ed25519 + ML-DSA-65"
        payload["signature_envelope"]["cose_alg_id"] = -49
        payload["signature_envelope"]["signed_date"] = PQC_CUTOFF_DATE_STR

    def _post_2028_ml_dsa_65(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signature_profile"] = "ML_DSA_65"
        payload["signature_envelope"]["algorithm"] = "ML-DSA-65"
        payload["signature_envelope"]["cose_alg_id"] = -49
        payload["signature_envelope"]["signed_date"] = PQC_CUTOFF_DATE_STR

    def _ed25519_disallowed_post_2028(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signature_profile"] = "ED25519"
        payload["signature_envelope"]["algorithm"] = CANONICAL_ALGORITHM
        payload["signature_envelope"]["cose_alg_id"] = CANONICAL_COSE_ALG_ID
        payload["signature_envelope"]["signed_date"] = PQC_CUTOFF_DATE_STR

    def _pqc_profile_algorithm_mismatch(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signature_profile"] = "ML_DSA_65"
        payload["signature_envelope"]["algorithm"] = CANONICAL_ALGORITHM
        payload["signature_envelope"]["cose_alg_id"] = CANONICAL_COSE_ALG_ID
        payload["signature_envelope"]["signed_date"] = PQC_CUTOFF_DATE_STR

    def _trailing_nl_signed_date(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["signed_date"] = (
            f"{payload['signature_envelope']['signed_date']}\n"
        )

    def _trailing_nl_payload_digest(payload: dict[str, Any]) -> None:
        payload["signature_envelope"]["payload_digest"] = (
            f"{payload['signature_envelope']['payload_digest']}\n"
        )

    def _trailing_nl_suite_evidence_digest(payload: dict[str, Any]) -> None:
        payload["suite_results"][0]["evidence_digest"] = (
            f"{payload['suite_results'][0]['evidence_digest']}\n"
        )

    return (
        ("positive_within_epistemic_ceiling", True, None, _noop),
        ("positive_non_positive_failed_verdict", True, None, _non_positive_failed),
        ("positive_post_2028_hybrid_ed25519_ml_dsa_65", True, None, _post_2028_hybrid_pqc),
        ("positive_post_2028_ml_dsa_65", True, None, _post_2028_ml_dsa_65),
        ("negative_self_attestation_same_principal", False, "B-ASI-03", _self_attestation),
        ("negative_shared_signing_key", False, "B-ASI-03", _shared_signing_key),
        ("negative_signer_key_mismatch", False, "B-ASI-02", _signer_key_mismatch),
        ("negative_forbidden_verdict_asi_ready", False, "B-ASI-05", _forbidden_asi_ready),
        ("negative_forbidden_verdict_asi_safe", False, "B-ASI-05", _forbidden_asi_safe),
        ("negative_non_binary_suite_outcome", False, "B-ASI-01", _non_binary_suite_outcome),
        (
            "negative_positive_verdict_with_failed_suite",
            False,
            "B-ASI-01",
            _positive_with_failed_suite,
        ),
        (
            "negative_positive_verdict_with_open_blocker",
            False,
            "B-ASI-01",
            _positive_with_open_blocker,
        ),
        ("negative_open_blocker_count_mismatch", False, "B-ASI-01", _open_blocker_count_mismatch),
        ("negative_external_aad_divergence", False, "B-ASI-02", _external_aad_divergence),
        (
            "negative_verifier_plane_and_loop_violation",
            False,
            "B-ASI-08",
            _verifier_plane_and_loop_violation,
        ),
        (
            "negative_non_isolated_positive_verdict",
            False,
            "B-ASI-04",
            _non_isolated_positive_verdict,
        ),
        (
            "negative_premature_m01_m10_and_freeze_authorization",
            False,
            "B-ASI-12",
            _premature_m01_m10_and_freeze,
        ),
        ("negative_unknown_field_rejected", False, "B-ASI-11", _unknown_field),
        ("negative_ed25519_disallowed_post_2028", False, "B-ASI-02", _ed25519_disallowed_post_2028),
        (
            "negative_pqc_profile_algorithm_mismatch",
            False,
            "B-ASI-02",
            _pqc_profile_algorithm_mismatch,
        ),
        (
            "negative_trailing_newline_signed_date",
            False,
            "B-ASI-02",
            _trailing_nl_signed_date,
        ),
        (
            "negative_trailing_newline_payload_digest",
            False,
            "B-ASI-02",
            _trailing_nl_payload_digest,
        ),
        (
            "negative_trailing_newline_suite_evidence_digest",
            False,
            "B-ASI-11",
            _trailing_nl_suite_evidence_digest,
        ),
    )


def _make_pqc_binding_self_test_cases(
    schema: dict[str, Any],
    matrix: dict[str, Any],
    pqc_policy_schema: dict[str, Any],
) -> tuple[tuple[str, Callable[[], list[Violation]], str], ...]:
    def _schema_pqc_cutoff_drift() -> list[Violation]:
        mutated = copy.deepcopy(schema)
        mutated["x-aos-contract"]["pqc_cutoff_date"] = "2099-01-01"
        return validate_pqc_transition_binding(mutated, matrix, pqc_policy_schema)

    def _matrix_pqc_cutoff_drift() -> list[Violation]:
        mutated = copy.deepcopy(matrix)
        mutated["pqc_transition_policy"]["cutoff_date"] = "2030-01-01"
        return validate_pqc_transition_binding(schema, mutated, pqc_policy_schema)

    def _pqc_schema_missing_asi_ref() -> list[Violation]:
        mutated = copy.deepcopy(pqc_policy_schema)
        mutated["x-aos-contract"]["related_contracts"] = [
            item for item in mutated["x-aos-contract"]["related_contracts"] if item != CONTRACT_ID
        ]
        return validate_pqc_transition_binding(schema, matrix, mutated)

    def _schema_pqc_readonly_ref_cutoff_divergence() -> list[Violation]:
        mutated = copy.deepcopy(schema)
        mutated["x-aos-contract"]["read_only_contract_references"][
            "aos_pqc_transition_policy_v0_1"
        ]["cutoff_date"] = "2030-01-01"
        return validate_pqc_transition_binding(mutated, matrix, pqc_policy_schema)

    def _matrix_pqc_readonly_ref_cutoff_divergence() -> list[Violation]:
        mutated = copy.deepcopy(matrix)
        mutated["read_only_contract_references"]["aos_pqc_transition_policy_v0_1"][
            "cutoff_date"
        ] = "2030-01-01"
        return validate_pqc_transition_binding(schema, mutated, pqc_policy_schema)

    return (
        ("negative_schema_pqc_cutoff_drift", _schema_pqc_cutoff_drift, "B-ASI-02"),
        ("negative_matrix_pqc_cutoff_drift", _matrix_pqc_cutoff_drift, "B-ASI-02"),
        (
            "negative_schema_pqc_readonly_ref_cutoff_divergence",
            _schema_pqc_readonly_ref_cutoff_divergence,
            "B-ASI-02",
        ),
        (
            "negative_matrix_pqc_readonly_ref_cutoff_divergence",
            _matrix_pqc_readonly_ref_cutoff_divergence,
            "B-ASI-02",
        ),
        (
            "negative_pqc_policy_schema_missing_asi_related_contract",
            _pqc_schema_missing_asi_ref,
            "B-ASI-02",
        ),
    )


def run_self_test(
    schema_path: Path,
    matrix_path: Path | None = None,
    pqc_policy_schema_path: Path | None = None,
    *,
    repo_root: Path | None = None,
) -> VerificationReport:
    """Executa auto-teste determinístico offline e fail-closed sobre o schema e vetores canônicos."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    resolved_matrix_path, resolved_pqc_path = _resolve_pqc_binding_paths(
        matrix_path, pqc_policy_schema_path, repo_root=repo_root
    )
    matrix, pqc_policy_schema, load_violations = _load_pqc_binding_artifacts(
        resolved_matrix_path, resolved_pqc_path
    )
    violations = list(validate_schema_contract(schema))
    violations.extend(load_violations)
    violations.extend(validate_pqc_transition_binding(schema, matrix, pqc_policy_schema))
    violations.extend(
        validate_readonly_contract_bindings(
            schema,
            repo_root=repo_root,
            matrix_path=resolved_matrix_path,
            pqc_schema_path=resolved_pqc_path,
        )
    )
    if violations:
        dedup_schema: list[Violation] = []
        seen_schema: set[tuple[str, str]] = set()
        for v in sorted(violations, key=lambda item: (item.code, item.message)):
            key = (v.code, v.message)
            if key not in seen_schema:
                seen_schema.add(key)
                dedup_schema.append(v)
        sorted_violations = tuple(dedup_schema)
        return VerificationReport(
            mode="self_test",
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
            violations=sorted_violations,
            self_test_summary={
                "cases": [],
                "cases_failed": 0,
                "cases_passed": 0,
                "cases_total": 0,
                "schema_verified": False,
            },
        )

    baseline = _build_self_test_baseline_envelope()
    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, expect_pass, expected_code, mutator in _make_self_test_cases():
        candidate = copy.deepcopy(baseline)
        mutator(candidate)
        case_report = verify_conformance_result(
            schema,
            candidate,
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
        )
        observed_codes = sorted({v.code for v in case_report.violations})
        if expect_pass:
            case_ok = case_report.passed and not observed_codes
        else:
            case_ok = (not case_report.passed) and (
                expected_code is None or expected_code in observed_codes
            )

        if case_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violation_code = expected_code or "B-ASI-11"
            violations.append(
                Violation(
                    violation_code,
                    f"falha no auto-teste {case_id!r}: esperado passed={expect_pass} "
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

    for case_id, runner, expected_code in _make_pqc_binding_self_test_cases(
        schema,
        matrix if isinstance(matrix, dict) else {},
        pqc_policy_schema if isinstance(pqc_policy_schema, dict) else {},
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
                    f"falha no auto-teste PQC {case_id!r}: esperado código={expected_code!r}, "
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

    sorted_violations = tuple(sorted(violations, key=lambda v: (v.code, v.message)))
    passed = not sorted_violations and cases_failed == 0
    return VerificationReport(
        mode="self_test",
        passed=passed,
        status="VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=sorted_violations,
        self_test_summary={
            "cases": case_records,
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
            "schema_verified": True,
        },
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI determinístico offline do contrato "
            "AOS-ASI-CONTROL-CONFORMANCE-v0.1 (fail-closed)."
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
        help="Caminho opcional para AOS-ASI-CONTROL-CONFORMANCE-v0.1.schema.json.",
    )
    parser.add_argument(
        "--matrix",
        type=Path,
        default=None,
        help="Caminho opcional para asi-reconciliation-matrix-v0.1.json.",
    )
    parser.add_argument(
        "--pqc-policy-schema",
        type=Path,
        default=None,
        help="Caminho opcional para AOS-PQC-TRANSITION-POLICY-v0.1.schema.json.",
    )
    parser.add_argument(
        "--result",
        type=Path,
        default=None,
        help="Caminho opcional para arquivo JSON de envelope ConformanceResult a verificar.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida apenas o schema fechado do contrato (modo padrão se --result for omitido).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa auto-teste determinístico offline (fail-closed) sobre o schema "
            "fechado e vetores positivos/negativos de ConformanceResult."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite resumo determinístico em JSON.",
    )
    return parser


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico (chaves ordenadas)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    schema_path = args.schema if args.schema is not None else (args.repo_root / DEFAULT_SCHEMA_REL)
    matrix_path = args.matrix if args.matrix is not None else (args.repo_root / DEFAULT_MATRIX_REL)
    pqc_policy_schema_path = (
        args.pqc_policy_schema
        if args.pqc_policy_schema is not None
        else (args.repo_root / DEFAULT_PQC_POLICY_SCHEMA_REL)
    )
    mode = (
        "self_test"
        if args.self_test
        else ("envelope" if args.result is not None and not args.check_schema else "schema_only")
    )

    try:
        if args.self_test:
            if args.result is not None or args.check_schema:
                raise AsiConformanceError(
                    "B-ASI-11",
                    "--self-test não pode ser combinado com --result ou --check-schema",
                )
            report = run_self_test(
                schema_path,
                matrix_path,
                pqc_policy_schema_path,
                repo_root=args.repo_root,
            )
        elif args.result is not None and not args.check_schema:
            report = verify_conformance_result_file(args.result, schema_path)
        else:
            report = verify_schema_file(
                schema_path,
                matrix_path,
                pqc_policy_schema_path,
                repo_root=args.repo_root,
            )
    except AsiConformanceError as exc:
        error_report = VerificationReport(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            schema_path=schema_path.as_posix(),
            schema_sha256="",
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
