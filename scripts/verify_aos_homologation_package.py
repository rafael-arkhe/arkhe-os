#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do pacote `AOS-HOMOLOGATION-PACKAGE-v0.1`.

Valida em modo fail-closed:
1. Fechamento estrutural Draft 2020-12 e metadados `x-aos-contract` de
   `docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json`
   (`additionalProperties: false` em todos os nós de objeto, travas
   `HOMOLOGATION = NOT_ESTABLISHED`, `FREEZE = FREEZE_NOT_AUTHORIZED`,
   `PREF/PEI != prova criptográfica ou garantia formal de não-vazamento`,
   regra `G12: verifier_identity != executor_identity` e catálogos integrais).
2. Conformidade estrutural e invariantes semânticos do envelope `HOMOLOGATION-REPORT`:
   - proibição de auto-atestação no Gate `G12` (`SELF_ATTESTATION_DETECTED`);
   - exigência de digests canônicos `^sha256:[0-9a-f]{64}$` em `report_digest`,
     `evidence_bundle_sha256` e nos critérios/gates promovidos (`MISSING_EVIDENCE_SHA256`,
     `FORGED_AC_PROMOTION`);
   - preservação integral da trava literal `PREF/PEI` (`PREF_PEI_OVERCLAIM_FORBIDDEN`);
   - bloqueio de promoção epistêmica e de `FREEZE_AUTHORIZED` sem homologação
     completa e reprodução independente (`FALSE_EPISTEMIC_PROMOTION`,
     `FREEZE_WITHOUT_HOMOLOGATION`);
   - cobertura exata e sem duplicatas de `G0..G12` (`INCOMPLETE_GATE_COVERAGE`) e
     `AOS-AC01..AC20` (`INCOMPLETE_CRITERIA_COVERAGE`);
   - consistência estrita de `violation_codes` (obrigatório e não vazio em
     `REJECTED_FAIL_CLOSED`; vazio em `DRAFT_NOT_ESTABLISHED` e
     `HOMOLOGATION_VERIFIED_IN_SCOPE`);
   - preservação do substrato oficial `ARKHE-OS / LINUX-KERNEL-SUBSTRATE` (§2.4).
3. Autoteste determinístico offline (`--self-test`) sem uso de `assert`
   (compatível com `python3 -O`), emitindo saída JSON determinística.
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import os
import re
import sys
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_aos_pqc_transition_policy as pqc_policy  # noqa: E402

PACKAGE_ID = "AOS-HOMOLOGATION-PACKAGE"
PACKAGE_VERSION = "0.1.0-draft"
CONTRACT_ID = "AOS-HOMOLOGATION-PACKAGE-v0.1"
ENVELOPE_SCHEMA_VERSION = "aos.homologation.report.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.homologation.verifier_report.v0.1"
ENVELOPE_KIND = "HOMOLOGATION-REPORT"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
NORMATIVE_DOC_PATH = "docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.md"
DEFAULT_SCHEMA_REL = Path("docs/contracts/AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json")
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

PREF_PEI_DISCLAIMER = "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"
G12_IDENTITY_RULE = "verifier_identity != executor_identity"
PQC_POLICY_CONTRACT_ID = pqc_policy.CONTRACT_ID
PQC_POLICY_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PQC-TRANSITION-POLICY-v0.1.schema.json"
)
PQC_CUTOFF_DATE = pqc_policy.CUTOFF_DATE
PQC_CLOSED_SIGNATURE_PROFILES: tuple[str, ...] = (
    "ED25519",
    "HYBRID_ED25519_ML_DSA_65",
    "ML_DSA_65",
)

REQUIRED_CONTRACTS: tuple[str, ...] = (
    "AOS-HW-001",
    "AOS-BOOT-001",
    "AOS-PROC-001",
    "AOS-MEM-001",
    "AOS-IPC-001",
    "AOS-DEV-001",
    "AOS-FS-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-EVIDENCE-001",
)
REQUIRED_FIXTURES: tuple[str, ...] = tuple(f"AOS-FX-{i:03d}" for i in range(1, 41))
REQUIRED_ACCEPTANCE_CRITERIA: tuple[str, ...] = tuple(f"AOS-AC{i:02d}" for i in range(1, 21))
REQUIRED_INVARIANTS: tuple[str, ...] = tuple(f"AOS-I{i:02d}" for i in range(1, 21))
REQUIRED_MEMORY_INVARIANTS: tuple[str, ...] = tuple(f"AOS-MEM-I{i:02d}" for i in range(1, 9))
REQUIRED_THREATS: tuple[str, ...] = tuple(f"AOS-T{i:02d}" for i in range(1, 25))
REQUIRED_TEST_LEVELS: tuple[str, ...] = tuple(f"T{i}" for i in range(8))
REQUIRED_GATES: tuple[str, ...] = tuple(f"G{i}" for i in range(13))

CANONICAL_VIOLATION_CODES: frozenset[str] = frozenset(
    {
        "SELF_ATTESTATION_DETECTED",
        "MISSING_EVIDENCE_SHA256",
        "FORGED_AC_PROMOTION",
        "FALSE_EPISTEMIC_PROMOTION",
        "FREEZE_WITHOUT_HOMOLOGATION",
        "PREF_PEI_OVERCLAIM_FORBIDDEN",
        "INCOMPLETE_CRITERIA_COVERAGE",
        "INCOMPLETE_GATE_COVERAGE",
        "UNKNOWN_FIELD_REJECTED",
        pqc_policy.CODE_ED25519_SIGN_DISALLOWED_POST_2028,
        pqc_policy.CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
        pqc_policy.CODE_ED25519_LEGACY_PROVENANCE_POST_CUTOFF_INVALID,
    }
)

EXPECTED_X_AOS_SCALARS: dict[str, str] = {
    "package_id": PACKAGE_ID,
    "version": PACKAGE_VERSION,
    "normative_document_path": NORMATIVE_DOC_PATH,
    "substrate": CANONICAL_SUBSTRATE,
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "tests_status": "NOT_RUN",
    "homologation_status": "NOT_ESTABLISHED",
    "reproduction_status": "PENDING",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
    "g12_independent_verifier_rule": G12_IDENTITY_RULE,
    "pqc_transition_policy_ref": PQC_POLICY_CONTRACT_ID,
    "pqc_transition_policy_schema_id": PQC_POLICY_SCHEMA_ID,
    "pqc_cutoff_date": PQC_CUTOFF_DATE,
}

EXPECTED_X_AOS_LISTS: dict[str, tuple[str, ...]] = {
    "closed_contracts": REQUIRED_CONTRACTS,
    "fixtures": REQUIRED_FIXTURES,
    "acceptance_criteria": REQUIRED_ACCEPTANCE_CRITERIA,
    "invariants": REQUIRED_INVARIANTS,
    "memory_invariants": REQUIRED_MEMORY_INVARIANTS,
    "threats": REQUIRED_THREATS,
    "test_levels": REQUIRED_TEST_LEVELS,
    "gates": REQUIRED_GATES,
    "pqc_signature_profiles": PQC_CLOSED_SIGNATURE_PROFILES,
}

SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")

AGI_GO_MATRIX_REL = Path("docs/contracts/agi-go-adversarial-matrix-v0.1.json")
AGI_GO_EVIDENCE_REPLAY_SCHEMA_REL = Path("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
AGI_GO_F0_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json",
    "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
    "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
    "docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
)
AGI_GO_F0_BLOCKERS: tuple[str, ...] = (
    "AGI-GO-B01",
    "AGI-GO-B02",
    "AGI-GO-B03",
    "AGI-GO-B04",
    "AGI-GO-B05",
)
AGI_GO_ALL_BLOCKERS: tuple[str, ...] = tuple(f"AGI-GO-B{idx:02d}" for idx in range(1, 19))
AGI_GO_EXPECTED_BLOCKER_STATUS = "OPEN (BLOCKING)"
AGI_GO_EXPECTED_BLOCKER_EVIDENCE_STATUS = "NOT_COLLECTED"
AGI_GO_EXPECTED_SCHEMA_X_AOS_VERSION = "1.0.0-draft"
AGI_GO_EXPECTED_SCHEMA_EPISTEMIC_STATUS = "SPECIFIED"
AGI_GO_EXPECTED_SCHEMA_IMPLEMENTATION_LOCK = "NOT_AUTHORIZED"
AGI_GO_EXPECTED_EPISTEMIC_LOCKS: dict[str, Any] = {
    "architecture": "ARCHITECTURE_DRAFT",
    "implementation": "NOT_AUTHORIZED",
    "code_gen": "NOT_AUTHORIZED",
    "fixtures": "NOT_AUTHORIZED",
    "tests": "NOT_RUN",
    "homologation": "NOT_ESTABLISHED",
    "independent_reproduction": "PENDING",
    "freeze": "NOT_AUTHORIZED",
    "go_runtime_files_permitted": False,
}
AGI_GO_EXPECTED_EPISTEMIC_LADDER: tuple[str, ...] = (
    "HYPOTHESIS",
    "SPECIFIED",
    "IMPLEMENTED",
    "EXPERIMENTALLY_VALIDATED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
)
AGI_GO_EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"AGI-GO-I{idx:02d}" for idx in range(1, 13))
AGI_GO_EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"AGI-GO-T{idx:02d}" for idx in range(1, 21))
AGI_GO_EXPECTED_LOGICAL_MESSAGE_CONTRACTS: tuple[str, ...] = (
    "AGENT_CREATE",
    "AGENT_REGISTER",
    "TASK_SUBMIT",
    "TASK_ASSIGN",
    "TASK_RESULT",
    "MODEL_INVOKE",
    "MODEL_RESPONSE",
    "MEMORY_QUERY",
    "MEMORY_WRITE_PROPOSAL",
    "TOOL_DISCOVER",
    "TOOL_EXECUTION_REQUEST",
    "AUTHORIZATION_DECISION",
    "EFFECT_OUTCOME",
    "CONTAINMENT_REQUEST",
    "EVALUATION_SUBMISSION",
    "MODEL_CHANGE_PROPOSAL",
    "MODEL_PROMOTION_DECISION",
    "REPRODUCTION_PACKAGE",
)
AGI_GO_EXPECTED_AACA_MAPPING_MODE = "READ_ONLY"
AGI_GO_EXPECTED_AACA_TARGET_LOOP_ID = "u9d5cRrs1Gw"
AGI_GO_SCAN_SKIP_DIRS: frozenset[str] = frozenset({".git", "target"})

DEFAULT_POST_G0_FIXTURES_REL = Path("docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json")
POST_G0_CONTRACT_SCHEMAS: dict[str, str] = {
    "AOS-HW-001": "docs/contracts/AOS-HW-001.schema.json",
    "AOS-BOOT-001": "docs/contracts/AOS-BOOT-001.schema.json",
    "AOS-PROC-001": "docs/contracts/AOS-PROC-001.schema.json",
    "AOS-MEM-001": "docs/contracts/AOS-MEM-001.schema.json",
    "AOS-IPC-001": "docs/contracts/AOS-IPC-001.schema.json",
    "AOS-DEV-001": "docs/contracts/AOS-DEV-001.schema.json",
    "AOS-FS-001": "docs/contracts/AOS-FS-001.schema.json",
    "AOS-EVIDENCE-001": "docs/contracts/AOS-EVIDENCE-001.schema.json",
}
POST_G0_G0_CONTRACTS_UNTOUCHED: tuple[str, ...] = (
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
)
POST_G0_WAVE_2_TO_4_CONTRACTS: frozenset[str] = frozenset(
    {
        "AOS-PROC-001",
        "AOS-MEM-001",
        "AOS-IPC-001",
        "AOS-DEV-001",
        "AOS-FS-001",
        "AOS-EVIDENCE-001",
    }
)
EXPECTED_POST_G0_CORPUS_TOP_LOCKS: dict[str, str] = {
    "schema_version": "aos.post_g0.fixtures.v0.1",
    "corpus_id": "AOS-POST-G0-FIXTURES-v0.1",
    "substrate": CANONICAL_SUBSTRATE,
    "json_schema_draft": JSON_SCHEMA_DRAFT_2020_12,
}
EXPECTED_POST_G0_CORPUS_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "tests_status": "NOT_RUN",
    "homologation_status": "NOT_ESTABLISHED",
    "reproduction_status": "PENDING",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
    "json_schema_accepted_ne_homologated": "JSON_SCHEMA_ACCEPTED != HOMOLOGATION_ESTABLISHED",
}


class HomologationVerifierError(ValueError):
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
    violations: tuple[Violation, ...]
    report_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None
    agi_go_f0_summary: dict[str, Any] | None = None
    post_g0_fixtures_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "mode": self.mode,
            "package_id": PACKAGE_ID,
            "passed": self.passed,
            "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.report_summary is not None:
            payload["report_summary"] = self.report_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        if self.agi_go_f0_summary is not None:
            payload["agi_go_f0_summary"] = self.agi_go_f0_summary
        if self.post_g0_fixtures_summary is not None:
            payload["post_g0_fixtures_summary"] = self.post_g0_fixtures_summary
        return payload


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip())


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PREFIXED_RE.fullmatch(value))


def _reject_non_finite_constant(token: str) -> Any:
    raise HomologationVerifierError(
        "SCHEMA_VALIDATION_FAILED",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise HomologationVerifierError(
                "SCHEMA_VALIDATION_FAILED",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        out[key] = value
    return out


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito rejeitando chaves duplicadas e NaN/Infinity/-Infinity."""
    try:
        return json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"JSON inválido: {exc}",
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def _is_inside_conditional_branch(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    violations: list[Violation],
) -> None:
    if isinstance(node, dict):
        if (node.get("type") == "object" or "properties" in node) and not (
            _is_inside_conditional_branch(pointer)
        ):
            if node.get("additionalProperties") is not False:
                violations.append(
                    Violation(
                        "UNKNOWN_FIELD_REJECTED",
                        f"nó de objeto sem additionalProperties=false em {pointer or '/'}",
                    )
                )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            _check_all_object_nodes_closed(value, f"{pointer}/{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", violations)


def validate_schema_contract(schema: dict[str, Any]) -> list[Violation]:
    """Valida fechamento Draft 2020-12 e metadados normativos `x-aos-contract`."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_all_object_nodes_closed(schema, "", violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                "metadado obrigatório x-aos-contract ausente ou inválido no schema",
            )
        )
        return violations

    for key, expected_val in EXPECTED_X_AOS_SCALARS.items():
        observed = meta.get(key)
        if observed != expected_val:
            code = (
                "PREF_PEI_OVERCLAIM_FORBIDDEN"
                if key == "pref_pei_epistemic_lock"
                else "SCHEMA_VALIDATION_FAILED"
            )
            violations.append(
                Violation(
                    code,
                    f"x-aos-contract.{key} divergente: esperado {expected_val!r}, "
                    f"obtido {observed!r}",
                )
            )

    for key, expected_items in EXPECTED_X_AOS_LISTS.items():
        observed_list = meta.get(key)
        if not isinstance(observed_list, list) or tuple(observed_list) != expected_items:
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"x-aos-contract.{key} divergente do catálogo canônico "
                    f"(esperado {len(expected_items)} itens ordenados)",
                )
            )

    return violations


def _classify_schema_error(error: ValidationError) -> str:
    path_parts = [str(part) for part in error.absolute_path]
    path_str = "/".join(path_parts)

    if error.validator == "additionalProperties":
        return "UNKNOWN_FIELD_REJECTED"
    if any(part.startswith("pref_pei_") for part in path_parts):
        return "PREF_PEI_OVERCLAIM_FORBIDDEN"
    if "self_attestation_allowed" in path_parts or "independent_verifier_required" in path_parts:
        return "SELF_ATTESTATION_DETECTED"
    if "evidence_sha256" in path_parts or "evidence_bundle_sha256" in path_parts:
        return "MISSING_EVIDENCE_SHA256"
    if "report_digest" in path_parts:
        return "MISSING_EVIDENCE_SHA256"
    if "freeze_status" in path_parts or (
        len(path_parts) >= 2 and path_parts[0] == "package_status" and path_parts[1] == "freeze"
    ):
        return "FREEZE_WITHOUT_HOMOLOGATION"
    if "gate_evaluations" in path_parts:
        return "INCOMPLETE_GATE_COVERAGE"
    if "acceptance_criteria_results" in path_parts:
        return "INCOMPLETE_CRITERIA_COVERAGE"
    if "epistemic_boundaries" in path_parts or "package_status" in path_parts:
        return "FALSE_EPISTEMIC_PROMOTION"
    if path_str == "violation_codes" or "violation_codes" in path_parts:
        return "VIOLATION_CODES_INVALID"
    return "SCHEMA_VALIDATION_FAILED"


def _dedupe_and_sort_violations(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    seen: set[tuple[str, str]] = set()
    unique: list[Violation] = []
    for violation in violations:
        key = (violation.code, violation.message)
        if key not in seen:
            seen.add(key)
            unique.append(violation)
    unique.sort(key=lambda item: (item.code, item.message))
    return tuple(unique)


def verify_homologation_report(
    schema: dict[str, Any],
    report: dict[str, Any],
    *,
    schema_path: str,
    schema_sha256: str,
) -> VerificationReport:
    """Valida um envelope `HOMOLOGATION-REPORT` contra o schema e regras semânticas fail-closed."""
    violations: list[Violation] = list(validate_schema_contract(schema))

    validator = Draft202012Validator(schema)
    schema_errors = sorted(
        validator.iter_errors(report),
        key=lambda err: (
            "/".join(str(p) for p in err.absolute_path),
            err.validator,
            err.message,
        ),
    )
    for err in schema_errors:
        ptr = "/" + "/".join(str(p) for p in err.absolute_path) if err.absolute_path else "/"
        violations.append(
            Violation(
                _classify_schema_error(err),
                f"schema ({ptr}): {err.message}",
            )
        )

    # 1. Regra terminológica de substrato (§2.4).
    substrate = report.get("substrate")
    if substrate != CANONICAL_SUBSTRATE:
        violations.append(
            Violation(
                "FALSE_EPISTEMIC_PROMOTION",
                f"substrato inválido (§2.4): esperado {CANONICAL_SUBSTRATE!r}, obtido {substrate!r}",
            )
        )

    # 2. Digest canônico do envelope.
    report_digest = report.get("report_digest")
    if not _is_valid_sha256_prefixed(report_digest):
        violations.append(
            Violation(
                "MISSING_EVIDENCE_SHA256",
                "report_digest deve obedecer ao formato canônico ^sha256:[0-9a-f]{64}$",
            )
        )

    # 3. Verificação independente e proibição de auto-atestação (Gate G12).
    indep = report.get("independent_verification")
    if isinstance(indep, dict):
        if indep.get("self_attestation_allowed") is not False:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.self_attestation_allowed deve ser false",
                )
            )
        if indep.get("independent_verifier_required") is not True:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "independent_verification.independent_verifier_required deve ser true",
                )
            )
        exec_id = indep.get("executor_identity")
        verifier_id = indep.get("verifier_identity")
        if _is_non_empty_str(exec_id) and _is_non_empty_str(verifier_id):
            if exec_id.strip().casefold() == verifier_id.strip().casefold():
                violations.append(
                    Violation(
                        "SELF_ATTESTATION_DETECTED",
                        "auto-atestação proibida no Gate G12: "
                        "verifier_identity deve diferir de executor_identity",
                    )
                )
        repro_status = indep.get("reproduction_status")
        g12_sep = indep.get("g12_identity_separation_verified")
        if repro_status == "INDEPENDENTLY_REPRODUCED" and g12_sep is not True:
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "reproduction_status=INDEPENDENTLY_REPRODUCED exige "
                    "g12_identity_separation_verified=true",
                )
            )
    else:
        violations.append(
            Violation(
                "SELF_ATTESTATION_DETECTED",
                "bloco independent_verification ausente ou inválido",
            )
        )

    # 4. Travas literais de PREF/PEI (AOS-I20).
    epistemic = report.get("epistemic_boundaries")
    if isinstance(epistemic, dict):
        if epistemic.get("pref_pei_is_cryptographic_proof") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_cryptographic_proof deve ser false",
                )
            )
        if epistemic.get("pref_pei_is_formal_non_leakage_guarantee") is not False:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    "epistemic_boundaries.pref_pei_is_formal_non_leakage_guarantee deve ser false",
                )
            )
        if epistemic.get("pref_pei_disclaimer") != PREF_PEI_DISCLAIMER:
            violations.append(
                Violation(
                    "PREF_PEI_OVERCLAIM_FORBIDDEN",
                    f"epistemic_boundaries.pref_pei_disclaimer deve preservar a cláusula "
                    f"literal {PREF_PEI_DISCLAIMER!r}",
                )
            )
    else:
        violations.append(
            Violation(
                "PREF_PEI_OVERCLAIM_FORBIDDEN",
                "bloco epistemic_boundaries ausente ou inválido",
            )
        )

    # 5. Cobertura exata e sem duplicatas dos 13 Gates (G0..G12).
    gates_raw = report.get("gate_evaluations")
    gate_items: list[dict[str, Any]] = []
    if isinstance(gates_raw, list):
        seen_gates: set[str] = set()
        for idx, item in enumerate(gates_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate_evaluations[{idx}] deve ser objeto",
                    )
                )
                continue
            gate_items.append(item)
            gid = item.get("gate_id")
            if not isinstance(gid, str) or gid not in REQUIRED_GATES:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate_id inválido em gate_evaluations[{idx}]: {gid!r}",
                    )
                )
            elif gid in seen_gates:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate duplicado em gate_evaluations: {gid}",
                    )
                )
            else:
                seen_gates.add(gid)
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"gate {gid!r} em VERIFIED_IN_SCOPE exige evidence_sha256 canônico",
                    )
                )
        for req_gate in REQUIRED_GATES:
            if req_gate not in seen_gates:
                violations.append(
                    Violation(
                        "INCOMPLETE_GATE_COVERAGE",
                        f"gate obrigatório ausente em gate_evaluations: {req_gate}",
                    )
                )
    else:
        violations.append(
            Violation(
                "INCOMPLETE_GATE_COVERAGE",
                "gate_evaluations ausente ou não é lista",
            )
        )

    # 6. Cobertura exata e sem duplicatas dos 20 critérios (AOS-AC01..AC20).
    criteria_raw = report.get("acceptance_criteria_results")
    criteria_items: list[dict[str, Any]] = []
    if isinstance(criteria_raw, list):
        seen_criteria: set[str] = set()
        for idx, item in enumerate(criteria_raw):
            if not isinstance(item, dict):
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"acceptance_criteria_results[{idx}] deve ser objeto",
                    )
                )
                continue
            criteria_items.append(item)
            cid = item.get("criterion_id")
            if not isinstance(cid, str) or cid not in REQUIRED_ACCEPTANCE_CRITERIA:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"criterion_id inválido em acceptance_criteria_results[{idx}]: {cid!r}",
                    )
                )
            elif cid in seen_criteria:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"critério duplicado em acceptance_criteria_results: {cid}",
                    )
                )
            else:
                seen_criteria.add(cid)
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"critério {cid!r} em VERIFIED_IN_SCOPE exige evidence_sha256 canônico",
                    )
                )
        for req_ac in REQUIRED_ACCEPTANCE_CRITERIA:
            if req_ac not in seen_criteria:
                violations.append(
                    Violation(
                        "INCOMPLETE_CRITERIA_COVERAGE",
                        f"critério obrigatório ausente em acceptance_criteria_results: {req_ac}",
                    )
                )
    else:
        violations.append(
            Violation(
                "INCOMPLETE_CRITERIA_COVERAGE",
                "acceptance_criteria_results ausente ou não é lista",
            )
        )

    # 7. Consistência de promoção epistêmica, homologação e freeze (AOS-I20 / §15.4).
    verdict = report.get("report_verdict")
    pkg_status = (
        report.get("package_status") if isinstance(report.get("package_status"), dict) else {}
    )
    ep_dict = epistemic if isinstance(epistemic, dict) else {}
    indep_dict = indep if isinstance(indep, dict) else {}

    declared_epistemic = ep_dict.get("declared_epistemic_status")
    homologation_state = pkg_status.get("homologation")
    freeze_epistemic = ep_dict.get("freeze_status")
    freeze_pkg = pkg_status.get("freeze")

    wants_freeze = freeze_epistemic == "FREEZE_AUTHORIZED" or freeze_pkg == "FREEZE_AUTHORIZED"
    is_promoted = (
        verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
        or declared_epistemic == "VERIFIED_IN_SCOPE"
        or homologation_state == "HOMOLOGATION_ESTABLISHED"
        or wants_freeze
    )

    if wants_freeze:
        freeze_preconditions_ok = (
            freeze_epistemic == "FREEZE_AUTHORIZED"
            and freeze_pkg == "FREEZE_AUTHORIZED"
            and verdict == "HOMOLOGATION_VERIFIED_IN_SCOPE"
            and homologation_state == "HOMOLOGATION_ESTABLISHED"
            and pkg_status.get("reproduction") == "INDEPENDENTLY_REPRODUCED"
            and indep_dict.get("g12_identity_separation_verified") is True
            and indep_dict.get("reproduction_status") == "INDEPENDENTLY_REPRODUCED"
            and _is_valid_sha256_prefixed(indep_dict.get("evidence_bundle_sha256"))
            and declared_epistemic == "VERIFIED_IN_SCOPE"
            and _is_non_empty_str(ep_dict.get("homologation_report_ref"))
        )
        if not freeze_preconditions_ok:
            violations.append(
                Violation(
                    "FREEZE_WITHOUT_HOMOLOGATION",
                    "FREEZE_AUTHORIZED exige homologação estabelecida, "
                    "reprodução independente G12 e evidência SHA-256 completa",
                )
            )

    if is_promoted:
        if verdict != "HOMOLOGATION_VERIFIED_IN_SCOPE":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige report_verdict=HOMOLOGATION_VERIFIED_IN_SCOPE",
                )
            )
        if declared_epistemic != "VERIFIED_IN_SCOPE":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige epistemic_boundaries.declared_epistemic_status=VERIFIED_IN_SCOPE",
                )
            )
        if homologation_state != "HOMOLOGATION_ESTABLISHED":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.homologation=HOMOLOGATION_ESTABLISHED",
                )
            )
        if pkg_status.get("reproduction") != "INDEPENDENTLY_REPRODUCED":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.reproduction=INDEPENDENTLY_REPRODUCED",
                )
            )
        if pkg_status.get("tests") != "EXECUTED_T0_T7":
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige package_status.tests=EXECUTED_T0_T7",
                )
            )
        if not _is_non_empty_str(ep_dict.get("homologation_report_ref")):
            violations.append(
                Violation(
                    "FALSE_EPISTEMIC_PROMOTION",
                    "promoção exige epistemic_boundaries.homologation_report_ref não vazio",
                )
            )
        if indep_dict.get("g12_identity_separation_verified") is not True or (
            indep_dict.get("reproduction_status") != "INDEPENDENTLY_REPRODUCED"
        ):
            violations.append(
                Violation(
                    "SELF_ATTESTATION_DETECTED",
                    "promoção exige verificação independente G12 concluída",
                )
            )
        if not _is_valid_sha256_prefixed(indep_dict.get("evidence_bundle_sha256")):
            violations.append(
                Violation(
                    "MISSING_EVIDENCE_SHA256",
                    "promoção exige independent_verification.evidence_bundle_sha256 canônico",
                )
            )

        for gate in gate_items:
            gid = gate.get("gate_id", "?")
            if gate.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256_prefixed(
                gate.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"gate {gid!r} deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida",
                    )
                )

        for item in criteria_items:
            cid = item.get("criterion_id", "?")
            if item.get("status") != "VERIFIED_IN_SCOPE" or not _is_valid_sha256_prefixed(
                item.get("evidence_sha256")
            ):
                violations.append(
                    Violation(
                        "FORGED_AC_PROMOTION",
                        f"critério {cid!r} deve estar VERIFIED_IN_SCOPE com evidence_sha256 válida",
                    )
                )
    else:
        for item in criteria_items:
            cid = item.get("criterion_id", "?")
            if item.get("status") == "VERIFIED_IN_SCOPE":
                violations.append(
                    Violation(
                        "FORGED_AC_PROMOTION",
                        f"critério {cid!r} não pode ser promovido para VERIFIED_IN_SCOPE "
                        "sem relatório de homologação válido",
                    )
                )

    # 8. Consistência de violation_codes com report_verdict (rejeição explícita).
    raw_violation_codes = report.get("violation_codes")
    if not isinstance(raw_violation_codes, list):
        violations.append(
            Violation(
                "VIOLATION_CODES_INVALID",
                "violation_codes deve ser uma lista",
            )
        )
    else:
        invalid_entries = [
            code
            for code in raw_violation_codes
            if not isinstance(code, str) or code not in CANONICAL_VIOLATION_CODES
        ]
        if invalid_entries:
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    f"violation_codes contém código fora do catálogo canônico: {invalid_entries!r}",
                )
            )
        if verdict == "REJECTED_FAIL_CLOSED" and len(raw_violation_codes) == 0:
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    "report_verdict=REJECTED_FAIL_CLOSED exige violation_codes não vazio "
                    "(rejeição silenciosa proibida)",
                )
            )
        if verdict in {"DRAFT_NOT_ESTABLISHED", "HOMOLOGATION_VERIFIED_IN_SCOPE"} and (
            len(raw_violation_codes) > 0
        ):
            violations.append(
                Violation(
                    "VIOLATION_CODES_INVALID",
                    f"report_verdict={verdict} exige violation_codes vazio",
                )
            )

    # 9. Conformidade fail-closed com AOS-PQC-TRANSITION-POLICY-v0.1 (corte 2028-01-01).
    pqc_compliance = report.get("pqc_policy_compliance")
    if pqc_compliance is not None:
        if not isinstance(pqc_compliance, dict):
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    "pqc_policy_compliance deve ser um objeto JSON fechado",
                )
            )
        else:
            if pqc_compliance.get("policy_id") != PQC_POLICY_CONTRACT_ID:
                violations.append(
                    Violation(
                        "SCHEMA_VALIDATION_FAILED",
                        f"pqc_policy_compliance.policy_id deve ser {PQC_POLICY_CONTRACT_ID!r}, "
                        f"obtido {pqc_compliance.get('policy_id')!r}",
                    )
                )
            if pqc_compliance.get("cutoff_date") != PQC_CUTOFF_DATE:
                violations.append(
                    Violation(
                        "SCHEMA_VALIDATION_FAILED",
                        f"pqc_policy_compliance.cutoff_date deve ser {PQC_CUTOFF_DATE!r}, "
                        f"obtido {pqc_compliance.get('cutoff_date')!r}",
                    )
                )
            pqc_eval_payload = {
                "signature_evaluation": {
                    "operation": pqc_compliance.get("operation"),
                    "signature_profile": pqc_compliance.get("signature_profile"),
                    "evaluated_date": pqc_compliance.get("evaluated_date"),
                    "usage_mode": pqc_compliance.get("usage_mode"),
                    "legacy_provenance": pqc_compliance.get("legacy_provenance"),
                    "verdict": pqc_compliance.get("policy_verdict"),
                    "rejection_code": pqc_compliance.get("rejection_code"),
                }
            }
            for pqc_violation in pqc_policy.validate_evaluation_semantics(pqc_eval_payload):
                violations.append(Violation(pqc_violation.code, pqc_violation.message))

            pqc_verdict = pqc_compliance.get("policy_verdict")
            pqc_rejection_code = pqc_compliance.get("rejection_code")
            if pqc_verdict == "REJECT_FAIL_CLOSED" and verdict != "REJECTED_FAIL_CLOSED":
                rej_code = (
                    pqc_rejection_code
                    if isinstance(pqc_rejection_code, str)
                    and pqc_rejection_code in pqc_policy.CANONICAL_REJECTION_CODES
                    else "SCHEMA_VALIDATION_FAILED"
                )
                violations.append(
                    Violation(
                        rej_code,
                        "envelope HOMOLOGATION-REPORT com pqc_policy_compliance.policy_verdict="
                        f"REJECT_FAIL_CLOSED ({rej_code}) exige report_verdict='REJECTED_FAIL_CLOSED', "
                        f"obtido {verdict!r}",
                    )
                )

    deduped = _dedupe_and_sort_violations(violations)
    passed = len(deduped) == 0
    return VerificationReport(
        mode="report",
        passed=passed,
        status="VERIFIED_REPORT" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path,
        schema_sha256=schema_sha256,
        violations=deduped,
        report_summary={
            "criteria_count": len(criteria_items),
            "gates_count": len(gate_items),
            "report_id": report.get("report_id")
            if isinstance(report.get("report_id"), str)
            else "",
            "report_verdict": verdict if isinstance(verdict, str) else "",
        },
    )


def verify_schema_file(schema_path: Path) -> VerificationReport:
    """Valida apenas o schema fechado Draft 2020-12 do pacote de homologação."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    violations = _dedupe_and_sort_violations(validate_schema_contract(schema))
    passed = len(violations) == 0
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=violations,
    )


def verify_report_file(report_path: Path, schema_path: Path) -> VerificationReport:
    """Carrega e valida um arquivo JSON de envelope `HOMOLOGATION-REPORT`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    report, _ = load_strict_json_file(report_path)
    return verify_homologation_report(
        schema,
        report,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
    )


def build_self_test_report_fixture(*, verified: bool) -> dict[str, Any]:
    """Constrói fixture determinística em memória para o `--self-test` (rascunho ou homologado)."""
    sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    gate_evaluations: list[dict[str, Any]] = []
    for gate in REQUIRED_GATES:
        if verified:
            status = "VERIFIED_IN_SCOPE"
        elif gate == "G0":
            status = "SPECIFIED_DRAFT"
        elif gate == "G11":
            status = "NOT_ESTABLISHED"
        elif gate == "G12":
            status = "PENDING"
        else:
            status = "NOT_STARTED"
        gate_evaluations.append(
            {
                "gate_id": gate,
                "status": status,
                "evidence_sha256": sha if verified else None,
            }
        )

    acceptance_criteria_results: list[dict[str, Any]] = []
    for idx in range(1, 21):
        gate = REQUIRED_GATES[(idx - 1) % len(REQUIRED_GATES)]
        contract = REQUIRED_CONTRACTS[(idx - 1) % len(REQUIRED_CONTRACTS)]
        mem_invs = ["AOS-MEM-I01", "AOS-MEM-I02"] if idx in {7, 8} else []
        acceptance_criteria_results.append(
            {
                "criterion_id": f"AOS-AC{idx:02d}",
                "status": "VERIFIED_IN_SCOPE" if verified else "NOT_RUN",
                "gates": [gate],
                "contracts": [contract],
                "invariants": [f"AOS-I{idx:02d}"],
                "memory_invariants": mem_invs,
                "threats": [f"AOS-T{idx:02d}"],
                "fixtures": [f"AOS-FX-{idx:03d}"],
                "test_levels": ["T0", "T1", "T2", "T7"],
                "evidence_sha256": sha if verified else None,
            }
        )

    return {
        "schema_version": ENVELOPE_SCHEMA_VERSION,
        "package_id": PACKAGE_ID,
        "envelope_kind": ENVELOPE_KIND,
        "substrate": CANONICAL_SUBSTRATE,
        "report_id": (
            "homologation-report-v0.1-g12-001" if verified else "homologation-draft-v0.1-000"
        ),
        "package_status": {
            "architecture": "APPROVED_G0" if verified else "SPECIFIED_DRAFT",
            "implementation": "IMPLEMENTED_IN_SCOPE" if verified else "NOT_AUTHORIZED",
            "tests": "EXECUTED_T0_T7" if verified else "NOT_RUN",
            "homologation": "HOMOLOGATION_ESTABLISHED" if verified else "NOT_ESTABLISHED",
            "reproduction": "INDEPENDENTLY_REPRODUCED" if verified else "PENDING",
            "freeze": "FREEZE_NOT_AUTHORIZED",
        },
        "independent_verification": {
            "executor_identity": "aos-executor-ci-runner-01",
            "verifier_identity": "aos-independent-auditor-02",
            "self_attestation_allowed": False,
            "independent_verifier_required": True,
            "g12_identity_separation_verified": verified,
            "reproduction_status": "INDEPENDENTLY_REPRODUCED" if verified else "PENDING",
            "evidence_bundle_sha256": sha if verified else None,
        },
        "pqc_policy_compliance": {
            "policy_id": PQC_POLICY_CONTRACT_ID,
            "cutoff_date": PQC_CUTOFF_DATE,
            "operation": "sign",
            "signature_profile": "HYBRID_ED25519_ML_DSA_65",
            "evaluated_date": PQC_CUTOFF_DATE,
            "usage_mode": "standard",
            "legacy_provenance": None,
            "policy_verdict": "ALLOW",
            "rejection_code": None,
        },
        "epistemic_boundaries": {
            "pref_pei_is_cryptographic_proof": False,
            "pref_pei_is_formal_non_leakage_guarantee": False,
            "pref_pei_disclaimer": PREF_PEI_DISCLAIMER,
            "declared_epistemic_status": "VERIFIED_IN_SCOPE" if verified else "SPECIFIED_DRAFT",
            "homologation_report_ref": (
                "docs/homologation/report-v0.1-g12.json" if verified else None
            ),
            "freeze_status": "FREEZE_NOT_AUTHORIZED",
        },
        "gate_evaluations": gate_evaluations,
        "acceptance_criteria_results": acceptance_criteria_results,
        "report_verdict": (
            "HOMOLOGATION_VERIFIED_IN_SCOPE" if verified else "DRAFT_NOT_ESTABLISHED"
        ),
        "violation_codes": [],
        "report_digest": sha,
    }


def _make_self_test_cases() -> tuple[
    tuple[str, bool, bool, str | None, Callable[[dict[str, Any]], None]],
    ...,
]:
    """Retorna matriz determinística `(case_id, use_verified_base, expect_pass, expected_code, mutator)`."""
    valid_sha = "sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"

    def _noop(_: dict[str, Any]) -> None:
        return None

    def _explicit_rejected(doc: dict[str, Any]) -> None:
        doc["report_verdict"] = "REJECTED_FAIL_CLOSED"
        doc["violation_codes"] = ["SELF_ATTESTATION_DETECTED"]

    def _self_attestation(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["verifier_identity"] = "AOS-EXECUTOR-CI-RUNNER-01"

    def _self_attest_flag_true(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["self_attestation_allowed"] = True

    def _no_independent_verifier(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["independent_verifier_required"] = False

    def _ac01_null_sha(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][0]["evidence_sha256"] = None

    def _ac20_bad_sha(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][19]["evidence_sha256"] = "sha256:not-a-valid-hex-digest"

    def _forged_ac_in_draft(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][0]["status"] = "VERIFIED_IN_SCOPE"
        doc["acceptance_criteria_results"][0]["evidence_sha256"] = valid_sha

    def _forged_verified_status(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["declared_epistemic_status"] = "VERIFIED_IN_SCOPE"

    def _forged_freeze_status(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["freeze_status"] = "FREEZE_AUTHORIZED"

    def _pref_pei_crypto_true(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_is_cryptographic_proof"] = True

    def _pref_pei_nonleak_true(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_is_formal_non_leakage_guarantee"] = True

    def _pref_pei_disclaimer_changed(doc: dict[str, Any]) -> None:
        doc["epistemic_boundaries"]["pref_pei_disclaimer"] = "PREF/PEI equivale a prova formal"

    def _silent_reject(doc: dict[str, Any]) -> None:
        doc["report_verdict"] = "REJECTED_FAIL_CLOSED"
        doc["violation_codes"] = []

    def _violation_codes_in_draft(doc: dict[str, Any]) -> None:
        doc["violation_codes"] = ["SELF_ATTESTATION_DETECTED"]

    def _unknown_root_field(doc: dict[str, Any]) -> None:
        doc["unexpected_field"] = True

    def _unknown_nested_field(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["bypass_g12"] = True

    def _duplicate_gate(doc: dict[str, Any]) -> None:
        doc["gate_evaluations"][12]["gate_id"] = "G0"

    def _duplicate_criterion(doc: dict[str, Any]) -> None:
        doc["acceptance_criteria_results"][19]["criterion_id"] = "AOS-AC01"

    def _forbidden_substrate(doc: dict[str, Any]) -> None:
        doc["substrate"] = "Kernel Arkhe"

    def _pqc_ed25519_pre_cutoff(doc: dict[str, Any]) -> None:
        doc["pqc_policy_compliance"]["signature_profile"] = "ED25519"
        doc["pqc_policy_compliance"]["evaluated_date"] = pqc_policy.ED25519_DEPRECATED_UNTIL
        doc["pqc_policy_compliance"]["policy_verdict"] = "ALLOW_DEPRECATED_WINDOW"
        doc["pqc_policy_compliance"]["rejection_code"] = None

    def _pqc_ml_dsa_65_post_cutoff(doc: dict[str, Any]) -> None:
        doc["pqc_policy_compliance"]["signature_profile"] = "ML_DSA_65"
        doc["pqc_policy_compliance"]["evaluated_date"] = PQC_CUTOFF_DATE
        doc["pqc_policy_compliance"]["policy_verdict"] = "ALLOW"
        doc["pqc_policy_compliance"]["rejection_code"] = None

    def _pqc_ed25519_sign_post_cutoff(doc: dict[str, Any]) -> None:
        doc["pqc_policy_compliance"]["signature_profile"] = "ED25519"
        doc["pqc_policy_compliance"]["operation"] = "sign"
        doc["pqc_policy_compliance"]["evaluated_date"] = PQC_CUTOFF_DATE
        doc["pqc_policy_compliance"]["policy_verdict"] = "ALLOW_DEPRECATED_WINDOW"
        doc["pqc_policy_compliance"]["rejection_code"] = None

    def _pqc_ed25519_verify_post_cutoff_no_provenance(doc: dict[str, Any]) -> None:
        doc["pqc_policy_compliance"]["signature_profile"] = "ED25519"
        doc["pqc_policy_compliance"]["operation"] = "verify"
        doc["pqc_policy_compliance"]["evaluated_date"] = PQC_CUTOFF_DATE
        doc["pqc_policy_compliance"]["usage_mode"] = "standard"
        doc["pqc_policy_compliance"]["legacy_provenance"] = None
        doc["pqc_policy_compliance"]["policy_verdict"] = "ALLOW"
        doc["pqc_policy_compliance"]["rejection_code"] = None

    return (
        ("positive_draft_report", False, True, None, _noop),
        ("positive_verified_report", True, True, None, _noop),
        ("positive_explicit_rejected_report", False, True, None, _explicit_rejected),
        ("positive_pqc_ed25519_pre_2028_cutoff", False, True, None, _pqc_ed25519_pre_cutoff),
        ("positive_pqc_ml_dsa_65_post_2028_cutoff", True, True, None, _pqc_ml_dsa_65_post_cutoff),
        (
            "negative_g12_self_attestation",
            True,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attestation,
        ),
        (
            "negative_self_attestation_allowed_true",
            False,
            False,
            "SELF_ATTESTATION_DETECTED",
            _self_attest_flag_true,
        ),
        (
            "negative_independent_verifier_required_false",
            False,
            False,
            "SELF_ATTESTATION_DETECTED",
            _no_independent_verifier,
        ),
        (
            "negative_ac01_null_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _ac01_null_sha,
        ),
        (
            "negative_ac20_invalid_evidence_sha256",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _ac20_bad_sha,
        ),
        ("negative_forged_ac_in_draft", False, False, "FORGED_AC_PROMOTION", _forged_ac_in_draft),
        (
            "negative_forged_verified_epistemic_status",
            False,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _forged_verified_status,
        ),
        (
            "negative_forged_freeze_authorized",
            False,
            False,
            "FREEZE_WITHOUT_HOMOLOGATION",
            _forged_freeze_status,
        ),
        (
            "negative_pref_pei_cryptographic_proof_true",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_crypto_true,
        ),
        (
            "negative_pref_pei_non_leakage_true",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_nonleak_true,
        ),
        (
            "negative_pref_pei_disclaimer_tampered",
            False,
            False,
            "PREF_PEI_OVERCLAIM_FORBIDDEN",
            _pref_pei_disclaimer_changed,
        ),
        (
            "negative_silent_rejection_without_violation_codes",
            False,
            False,
            "VIOLATION_CODES_INVALID",
            _silent_reject,
        ),
        (
            "negative_violation_codes_in_draft_verdict",
            False,
            False,
            "VIOLATION_CODES_INVALID",
            _violation_codes_in_draft,
        ),
        (
            "negative_unknown_root_field",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_root_field,
        ),
        (
            "negative_unknown_nested_field",
            False,
            False,
            "UNKNOWN_FIELD_REJECTED",
            _unknown_nested_field,
        ),
        (
            "negative_duplicate_gate_coverage",
            False,
            False,
            "INCOMPLETE_GATE_COVERAGE",
            _duplicate_gate,
        ),
        (
            "negative_duplicate_criteria_coverage",
            True,
            False,
            "INCOMPLETE_CRITERIA_COVERAGE",
            _duplicate_criterion,
        ),
        (
            "negative_forbidden_substrate_terminology",
            False,
            False,
            "FALSE_EPISTEMIC_PROMOTION",
            _forbidden_substrate,
        ),
        (
            "negative_ed25519_only_sign_post_2028_cutoff",
            True,
            False,
            pqc_policy.CODE_ED25519_SIGN_DISALLOWED_POST_2028,
            _pqc_ed25519_sign_post_cutoff,
        ),
        (
            "negative_ed25519_verify_post_2028_without_legacy_provenance",
            False,
            False,
            pqc_policy.CODE_ED25519_VERIFY_REQUIRES_LEGACY_PROVENANCE,
            _pqc_ed25519_verify_post_cutoff_no_provenance,
        ),
    )


def run_self_test(schema_path: Path, *, repo_root: Path | None = None) -> VerificationReport:
    """Executa autoteste determinístico offline e fail-closed sem uso de `assert`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    violations = list(validate_schema_contract(schema))
    if violations:
        sorted_violations = _dedupe_and_sort_violations(violations)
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
                "post_g0_fixtures_sha256": "",
                "post_g0_fixtures_verified": False,
                "schema_verified": False,
            },
        )

    draft_base = build_self_test_report_fixture(verified=False)
    verified_base = build_self_test_report_fixture(verified=True)

    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, use_verified_base, expect_pass, expected_code, mutator in _make_self_test_cases():
        candidate = copy.deepcopy(verified_base if use_verified_base else draft_base)
        mutator(candidate)
        case_report = verify_homologation_report(
            schema,
            candidate,
            schema_path=schema_path.as_posix(),
            schema_sha256=schema_sha256,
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
                    expected_code or "SCHEMA_VALIDATION_FAILED",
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

    effective_root = repo_root if repo_root is not None else schema_path.resolve().parents[2]
    post_g0_ok = False
    post_g0_sha = ""
    post_g0_observed_codes: list[str] = []
    post_g0_corpus: dict[str, Any] | None = None
    post_g0_schemas: dict[str, dict[str, Any]] | None = None
    post_g0_schema_digests: dict[str, str] = {}
    post_g0_target = (effective_root / DEFAULT_POST_G0_FIXTURES_REL).resolve()
    try:
        post_g0_corpus, post_g0_sha = load_strict_json_file(post_g0_target)
        post_g0_schemas, post_g0_schema_digests, schema_load_violations = _load_post_g0_schemas(
            effective_root.resolve()
        )
        post_g0_report = verify_post_g0_fixtures_in_memory(
            post_g0_corpus,
            post_g0_schemas,
            corpus_path=post_g0_target.as_posix(),
            corpus_sha256=post_g0_sha,
            live_schema_digests=post_g0_schema_digests,
            initial_violations=schema_load_violations,
        )
        post_g0_ok = post_g0_report.passed
        post_g0_observed_codes = sorted({v.code for v in post_g0_report.violations})
        if not post_g0_ok:
            violations.extend(post_g0_report.violations)
    except HomologationVerifierError as exc:
        post_g0_ok = False
        post_g0_observed_codes = [exc.code]
        violations.append(Violation(exc.code, str(exc)))

    if post_g0_ok:
        cases_passed += 1
    else:
        cases_failed += 1

    case_records.append(
        {
            "case_id": "positive_post_g0_fixtures_corpus",
            "expected_code": None,
            "expected_pass": True,
            "observed_codes": post_g0_observed_codes,
            "passed": post_g0_ok,
        }
    )

    # Mutações negativas pós-G0 em memória consolidadas no SSOT único.
    def _drop_fx040(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        c["cases"] = [item for item in c["cases"] if item.get("fixture_id") != "AOS-FX-040"]
        c["total_cases"] = len(c["cases"])

    def _flip_positive(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        for item in c["cases"]:
            if item.get("expected_valid") is True:
                item["expected_valid"] = False
                break

    def _flip_negative(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        for item in c["cases"]:
            if item.get("expected_valid") is False:
                item["expected_valid"] = True
                break

    def _tamper_epistemic(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        c["epistemic_locks"]["freeze_status"] = "FREEZE_AUTHORIZED"

    def _open_schema_object(_c: dict[str, Any], s: dict[str, dict[str, Any]]) -> None:
        s["AOS-PROC-001"]["additionalProperties"] = True

    def _drift_schema_fixtures(_c: dict[str, Any], s: dict[str, dict[str, Any]]) -> None:
        s["AOS-HW-001"]["x-aos-contract"]["fixtures"] = ["AOS-FX-025", "AOS-FX-027"]

    post_g0_negative_mutations: tuple[
        tuple[str, str, Callable[[dict[str, Any], dict[str, dict[str, Any]]], None]],
        ...,
    ] = (
        (
            "negative_post_g0_drop_fixture_aos_fx_040",
            "POST_G0_FIXTURE_COVERAGE_INVALID",
            _drop_fx040,
        ),
        (
            "negative_post_g0_flip_positive_case_to_invalid",
            "POST_G0_EXPECTATION_MISMATCH",
            _flip_positive,
        ),
        (
            "negative_post_g0_flip_negative_case_to_valid",
            "POST_G0_EXPECTATION_MISMATCH",
            _flip_negative,
        ),
        (
            "negative_post_g0_tamper_epistemic_freeze_lock",
            "POST_G0_EPISTEMIC_LOCK_VIOLATED",
            _tamper_epistemic,
        ),
        (
            "negative_post_g0_open_schema_additional_properties",
            "UNKNOWN_FIELD_REJECTED",
            _open_schema_object,
        ),
        (
            "negative_post_g0_drift_contract_fixture_catalog",
            "POST_G0_CONTRACT_FIXTURE_CATALOG_MISMATCH",
            _drift_schema_fixtures,
        ),
    )

    for mut_case_id, expected_code, mutator in post_g0_negative_mutations:
        if post_g0_corpus is None or post_g0_schemas is None:
            mut_ok = False
            mut_observed: list[str] = []
        else:
            mut_corpus = copy.deepcopy(post_g0_corpus)
            mut_schemas = copy.deepcopy(post_g0_schemas)
            mutator(mut_corpus, mut_schemas)
            mut_report = verify_post_g0_fixtures_in_memory(
                mut_corpus,
                mut_schemas,
                corpus_path=post_g0_target.as_posix(),
                corpus_sha256=post_g0_sha,
                live_schema_digests=post_g0_schema_digests,
            )
            mut_observed = sorted({v.code for v in mut_report.violations})
            mut_ok = (not mut_report.passed) and (expected_code in mut_observed)

        if mut_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    expected_code,
                    f"falha na mutação negativa pós-G0 {mut_case_id!r}: esperado código "
                    f"{expected_code!r}, obtido códigos={mut_observed}",
                )
            )

        case_records.append(
            {
                "case_id": mut_case_id,
                "expected_code": expected_code,
                "expected_pass": False,
                "observed_codes": mut_observed,
                "passed": mut_ok,
            }
        )

    # Validação de JSON estrito no autoteste: chaves duplicadas e NaN devem falhar fechado.
    for strict_case_id, bad_raw in (
        ("negative_strict_json_duplicate_keys", '{"a": 1, "a": 2}'),
        ("negative_strict_json_nan_constant", '{"a": NaN}'),
    ):
        caught_code = ""
        try:
            loads_strict_json(bad_raw)
        except HomologationVerifierError as exc:
            caught_code = exc.code
        strict_ok = caught_code == "SCHEMA_VALIDATION_FAILED"
        if strict_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"caso de JSON estrito {strict_case_id!r} não rejeitou com "
                    "SCHEMA_VALIDATION_FAILED",
                )
            )
        case_records.append(
            {
                "case_id": strict_case_id,
                "expected_code": "SCHEMA_VALIDATION_FAILED",
                "expected_pass": False,
                "observed_codes": [caught_code] if caught_code else [],
                "passed": strict_ok,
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
        violations=sorted_violations,
        self_test_summary={
            "cases": case_records,
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
            "post_g0_fixtures_sha256": post_g0_sha,
            "post_g0_fixtures_verified": post_g0_ok,
            "schema_verified": True,
        },
    )


def format_report_json(report: VerificationReport) -> str:
    """Serializa o relatório em JSON determinístico (chaves ordenadas)."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def _is_safe_relative_repo_path(rel_str: Any) -> bool:
    if not isinstance(rel_str, str) or not rel_str.strip():
        return False
    rel = Path(rel_str)
    if rel.is_absolute():
        return False
    return not any(part in {"", "..", "."} for part in rel.parts)


def _collect_go_files(repo_root: Path) -> list[str]:
    """Percorre `repo_root` em modo somente leitura buscando arquivos `.go` (ignorando `.git`/`target`)."""
    found: list[str] = []
    for current_root, dirnames, filenames in os.walk(repo_root, topdown=True, followlinks=False):
        dirnames[:] = sorted(d for d in dirnames if d not in AGI_GO_SCAN_SKIP_DIRS)
        root_path = Path(current_root)
        for filename in sorted(filenames):
            if filename.endswith(".go"):
                file_path = root_path / filename
                found.append(file_path.relative_to(repo_root).as_posix())
    found.sort()
    return found


def _compute_file_sha256_prefixed(path: Path) -> tuple[str, int]:
    """Calcula digest canônico `sha256:<hex>` e tamanho em bytes de um arquivo regular."""
    raw_bytes = path.read_bytes()
    return f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}", len(raw_bytes)


def _validate_agi_go_closed_id_inventory(
    raw_items: Any,
    field_name: str,
    expected_ids: tuple[str, ...],
    violations: list[Violation],
) -> int:
    """Valida inventário fechado de objetos com `id` único na matriz adversarial AGI-GO."""
    if not isinstance(raw_items, list):
        violations.append(
            Violation(
                "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                f"lista `{field_name}` ausente ou inválida em {AGI_GO_MATRIX_REL.as_posix()}",
            )
        )
        return 0

    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_items):
        if not isinstance(entry, dict):
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                    f"{field_name}[{idx}] deve ser objeto JSON em {AGI_GO_MATRIX_REL.as_posix()}",
                )
            )
            continue
        item_id = entry.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                    f"{field_name}[{idx}] sem identificador `id` válido em "
                    f"{AGI_GO_MATRIX_REL.as_posix()}",
                )
            )
            continue
        if item_id in seen_ids:
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                    f"identificador duplicado em `{field_name}` na matriz adversarial: {item_id!r}",
                )
            )
            continue
        seen_ids.add(item_id)

    expected_set = set(expected_ids)
    missing = sorted(expected_set - seen_ids)
    extra = sorted(seen_ids - expected_set)
    if missing:
        violations.append(
            Violation(
                "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                f"identificador(es) obrigatório(s) ausente(s) em `{field_name}`: {missing}",
            )
        )
    if extra:
        violations.append(
            Violation(
                "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                f"identificador(es) não registrado(s) em `{field_name}`: {extra}",
            )
        )
    return len(seen_ids & expected_set)


def verify_agi_go_f0(repo_root: Path) -> VerificationReport:
    """Verifica em modo somente leitura o inventário F0 de AGI-GO (8 schemas, `.go == 0`, `B01..B18`, `epistemic_locks`, `epistemic_label`/AACA e matriz adversarial)."""
    resolved_root = repo_root.resolve()
    matrix_path = resolved_root / AGI_GO_MATRIX_REL
    if not resolved_root.is_dir():
        raise HomologationVerifierError(
            "AGI_GO_F0_REPO_ROOT_INVALID",
            f"raiz de repositório ausente ou inválida: {repo_root.as_posix()}",
        )

    violations: list[Violation] = []

    # 1. Inventário fechado dos 8 schemas AGI-GO-*.schema.json (Draft 2020-12 e x-aos-contract).
    contracts_dir = resolved_root / "docs/contracts"
    discovered_schemas: tuple[str, ...] = (
        tuple(
            sorted(
                p.relative_to(resolved_root).as_posix()
                for p in contracts_dir.glob("AGI-GO-*.schema.json")
                if p.is_file()
            )
        )
        if contracts_dir.is_dir()
        else ()
    )
    if discovered_schemas != AGI_GO_F0_SCHEMAS:
        violations.append(
            Violation(
                "AGI_GO_F0_SCHEMA_INVENTORY_MISMATCH",
                "inventário fechado dos 8 schemas AGI-GO-*.schema.json divergente: "
                f"esperado={list(AGI_GO_F0_SCHEMAS)} encontrado={list(discovered_schemas)}",
            )
        )

    aos_schema_ids: set[str] = set()
    if contracts_dir.is_dir():
        for aos_path in sorted(contracts_dir.glob("AOS-*.schema.json")):
            if not aos_path.is_file():
                continue
            try:
                aos_doc, _ = load_strict_json_file(aos_path)
            except HomologationVerifierError as exc:
                violations.append(
                    Violation(
                        "AGI_GO_F0_SCHEMA_INVALID",
                        f"falha ao carregar schema AOS referenciado ({aos_path.name}): {exc}",
                    )
                )
                continue
            aos_id = aos_doc.get("$id")
            if isinstance(aos_id, str) and aos_id.strip():
                aos_schema_ids.add(aos_id.strip())

    schema_digests: dict[str, str] = {}
    loaded_schemas: dict[str, dict[str, Any]] = {}
    resolved_immutable_refs_count = 0
    for rel_schema in AGI_GO_F0_SCHEMAS:
        abs_schema = resolved_root / rel_schema
        try:
            parsed_schema, digest = load_strict_json_file(abs_schema)
        except HomologationVerifierError as exc:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"falha ao carregar schema {rel_schema}: {exc}",
                )
            )
            continue

        schema_digests[rel_schema] = digest
        loaded_schemas[rel_schema] = parsed_schema
        if parsed_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: $schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, "
                    f"obtido {parsed_schema.get('$schema')!r}",
                )
            )
        try:
            Draft202012Validator.check_schema(parsed_schema)
        except SchemaError as exc:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: schema Draft 2020-12 inválido: {exc.message}",
                )
            )

        schema_meta = parsed_schema.get("x-aos-contract")
        if not isinstance(schema_meta, dict):
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: bloco obrigatório `x-aos-contract` ausente ou inválido",
                )
            )
            continue

        if schema_meta.get("version") != AGI_GO_EXPECTED_SCHEMA_X_AOS_VERSION:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: x-aos-contract.version deve ser "
                    f"{AGI_GO_EXPECTED_SCHEMA_X_AOS_VERSION!r}, "
                    f"obtido {schema_meta.get('version')!r}",
                )
            )
        if schema_meta.get("epistemic_status") != AGI_GO_EXPECTED_SCHEMA_EPISTEMIC_STATUS:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: x-aos-contract.epistemic_status deve ser "
                    f"{AGI_GO_EXPECTED_SCHEMA_EPISTEMIC_STATUS!r}, "
                    f"obtido {schema_meta.get('epistemic_status')!r}",
                )
            )
        if schema_meta.get("implementation_lock") != AGI_GO_EXPECTED_SCHEMA_IMPLEMENTATION_LOCK:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: x-aos-contract.implementation_lock deve ser "
                    f"{AGI_GO_EXPECTED_SCHEMA_IMPLEMENTATION_LOCK!r}, "
                    f"obtido {schema_meta.get('implementation_lock')!r}",
                )
            )
        if schema_meta.get("go_code_authorized") is not False:
            violations.append(
                Violation(
                    "AGI_GO_F0_SCHEMA_INVALID",
                    f"{rel_schema}: x-aos-contract.go_code_authorized deve ser false, "
                    f"obtido {schema_meta.get('go_code_authorized')!r}",
                )
            )

        refs = schema_meta.get("immutable_contract_refs")
        if not isinstance(refs, dict) or not refs:
            violations.append(
                Violation(
                    "AGI_GO_F0_IMMUTABLE_REF_UNRESOLVED",
                    f"{rel_schema}: bloco obrigatório `x-aos-contract.immutable_contract_refs` "
                    "ausente, inválido ou vazio",
                )
            )
        else:
            for ref_key, ref_uri in sorted(refs.items()):
                if (
                    not isinstance(ref_uri, str)
                    or not ref_uri.strip()
                    or ref_uri.strip() not in aos_schema_ids
                ):
                    violations.append(
                        Violation(
                            "AGI_GO_F0_IMMUTABLE_REF_UNRESOLVED",
                            f"{rel_schema}#x-aos-contract.immutable_contract_refs.{ref_key}: "
                            f"URI {ref_uri!r} não corresponde a nenhum `$id` canônico de "
                            "docs/contracts/AOS-*.schema.json em disco",
                        )
                    )
                else:
                    resolved_immutable_refs_count += 1

    # 2. Trava F0: zero arquivos .go no repositório.
    go_files = _collect_go_files(resolved_root)
    if go_files:
        violations.append(
            Violation(
                "AGI_GO_F0_GO_FILES_FORBIDDEN",
                f"trava F0 (.go == 0) violada: detectado(s) {len(go_files)} arquivo(s) .go: "
                f"{go_files}",
            )
        )

    # 3. Matriz adversarial, epistemic_locks completo, bloqueios B01..B18 e integridade semântica.
    matrix_sha256 = ""
    go_runtime_files_permitted: Any = None
    blockers_summary: dict[str, dict[str, Any]] = {}
    artifact_sha256: dict[str, str] = {}
    verified_all_blockers_count = 0
    matrix_ladder: list[str] | None = None
    verified_invariants = 0
    verified_threats = 0
    verified_logical_contracts = 0
    aaca_mode_observed: Any = None
    aaca_target_loop_observed: Any = None

    matrix_doc: dict[str, Any] | None = None
    try:
        matrix_doc, matrix_sha256 = load_strict_json_file(matrix_path)
    except HomologationVerifierError as exc:
        violations.append(
            Violation(
                "AGI_GO_F0_MATRIX_INVALID",
                f"matriz adversarial obrigatória ausente ou inválida ({AGI_GO_MATRIX_REL.as_posix()}): {exc}",
            )
        )

    if matrix_doc is not None:
        epistemic_locks = matrix_doc.get("epistemic_locks")
        if not isinstance(epistemic_locks, dict):
            violations.append(
                Violation(
                    "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                    "bloco epistemic_locks ausente ou inválido na matriz adversarial AGI-GO",
                )
            )
        else:
            go_runtime_files_permitted = epistemic_locks.get("go_runtime_files_permitted")
            for lock_key, expected_lock_val in AGI_GO_EXPECTED_EPISTEMIC_LOCKS.items():
                observed_lock_val = epistemic_locks.get(lock_key)
                if observed_lock_val != expected_lock_val or type(observed_lock_val) is not type(
                    expected_lock_val
                ):
                    violations.append(
                        Violation(
                            "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                            f"trava epistêmica violada em {AGI_GO_MATRIX_REL.as_posix()}"
                            f"#epistemic_locks.{lock_key}: esperado {expected_lock_val!r}, "
                            f"obtido {observed_lock_val!r}",
                        )
                    )

        promo_policy = matrix_doc.get("promotion_policy")
        if not isinstance(promo_policy, dict):
            violations.append(
                Violation(
                    "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                    f"bloco `promotion_policy` ausente ou inválido em {AGI_GO_MATRIX_REL.as_posix()}",
                )
            )
        else:
            if promo_policy.get("fail_closed") is not True:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        "promotion_policy.fail_closed deve ser true na Fase F0",
                    )
                )
            if promo_policy.get("current_required_status") != AGI_GO_EXPECTED_BLOCKER_STATUS:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        "promotion_policy.current_required_status deve ser "
                        f"{AGI_GO_EXPECTED_BLOCKER_STATUS!r}, obtido "
                        f"{promo_policy.get('current_required_status')!r}",
                    )
                )

        raw_blockers = matrix_doc.get("blockers")
        blocker_by_id: dict[str, dict[str, Any]] = {}
        if not isinstance(raw_blockers, list):
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_INVALID",
                    "campo blockers ausente ou não é lista na matriz adversarial AGI-GO",
                )
            )
        else:
            for idx, item in enumerate(raw_blockers):
                if not isinstance(item, dict):
                    violations.append(
                        Violation(
                            "AGI_GO_F0_MATRIX_INVALID",
                            f"blockers[{idx}] deve ser objeto JSON na matriz adversarial AGI-GO",
                        )
                    )
                    continue
                bid = item.get("id")
                if not isinstance(bid, str) or not bid.strip():
                    violations.append(
                        Violation(
                            "AGI_GO_F0_MATRIX_INVALID",
                            f"blockers[{idx}] sem identificador `id` válido na matriz adversarial AGI-GO",
                        )
                    )
                    continue
                if bid in blocker_by_id:
                    violations.append(
                        Violation(
                            "AGI_GO_F0_MATRIX_INVALID",
                            f"bloqueio duplicado na matriz adversarial: {bid}",
                        )
                    )
                else:
                    blocker_by_id[bid] = item

            expected_all_set = set(AGI_GO_ALL_BLOCKERS)
            discovered_blockers_set = set(blocker_by_id.keys())
            extra_blockers = sorted(discovered_blockers_set - expected_all_set)
            if extra_blockers:
                violations.append(
                    Violation(
                        "AGI_GO_F0_BLOCKER_INVALID",
                        f"bloqueio(s) não registrado(s) no conjunto fechado AGI-GO-B01..B18: "
                        f"{extra_blockers}",
                    )
                )

        f0_blocker_set = set(AGI_GO_F0_BLOCKERS)
        for bid in AGI_GO_ALL_BLOCKERS:
            blocker = blocker_by_id.get(bid)
            if blocker is None:
                violations.append(
                    Violation(
                        "AGI_GO_F0_BLOCKER_MISSING",
                        f"bloqueio obrigatório ausente na matriz adversarial: {bid}",
                    )
                )
                continue

            verified_all_blockers_count += 1
            is_f0_blocker = bid in f0_blocker_set
            phase_gate = blocker.get("phase_gate")
            status = blocker.get("status")
            evidence_status = blocker.get("evidence_status")
            evidence_ref = blocker.get("evidence_ref")

            if is_f0_blocker and phase_gate != "F0":
                violations.append(
                    Violation(
                        "AGI_GO_F0_BLOCKER_INVALID",
                        f"bloqueio {bid} deve declarar phase_gate='F0' (obtido {phase_gate!r})",
                    )
                )
            if status != AGI_GO_EXPECTED_BLOCKER_STATUS:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        f"bloqueio {bid} deve permanecer em status={AGI_GO_EXPECTED_BLOCKER_STATUS!r} "
                        f"na Fase F0 (obtido {status!r})",
                    )
                )
            if evidence_status != AGI_GO_EXPECTED_BLOCKER_EVIDENCE_STATUS:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        f"bloqueio {bid} deve permanecer em "
                        f"evidence_status={AGI_GO_EXPECTED_BLOCKER_EVIDENCE_STATUS!r} na Fase F0 "
                        f"(obtido {evidence_status!r})",
                    )
                )
            if evidence_ref is not None:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        f"bloqueio {bid} deve manter evidence_ref=null enquanto "
                        f"evidence_status=NOT_COLLECTED (obtido {evidence_ref!r})",
                    )
                )
            if blocker.get("requires_independent_verification") is not True:
                violations.append(
                    Violation(
                        "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
                        f"bloqueio {bid} deve declarar requires_independent_verification=true",
                    )
                )

            if not is_f0_blocker:
                continue

            req_artifacts = blocker.get("required_artifacts")
            if not isinstance(req_artifacts, list) or len(req_artifacts) == 0:
                violations.append(
                    Violation(
                        "AGI_GO_F0_ARTIFACT_MISSING",
                        f"bloqueio {bid} deve declarar required_artifacts não vazio",
                    )
                )
                continue

            blocker_artifacts: dict[str, str] = {}
            for rel_artifact in req_artifacts:
                if not _is_safe_relative_repo_path(rel_artifact):
                    violations.append(
                        Violation(
                            "AGI_GO_F0_ARTIFACT_INVALID",
                            f"bloqueio {bid} contém caminho de artefato inseguro ou inválido: "
                            f"{rel_artifact!r}",
                        )
                    )
                    continue

                abs_artifact = resolved_root / rel_artifact
                if not abs_artifact.is_file():
                    violations.append(
                        Violation(
                            "AGI_GO_F0_ARTIFACT_MISSING",
                            f"artefato obrigatório ausente para {bid}: {rel_artifact}",
                        )
                    )
                    continue

                try:
                    digest, size_bytes = _compute_file_sha256_prefixed(abs_artifact)
                except OSError as exc:
                    violations.append(
                        Violation(
                            "AGI_GO_F0_ARTIFACT_INVALID",
                            f"falha ao ler artefato de {bid} ({rel_artifact}): {exc}",
                        )
                    )
                    continue

                if size_bytes == 0 or not _is_valid_sha256_prefixed(digest):
                    violations.append(
                        Violation(
                            "AGI_GO_F0_ARTIFACT_INVALID",
                            f"artefato de {bid} vazio ou com digest SHA-256 inválido: {rel_artifact}",
                        )
                    )
                    continue

                blocker_artifacts[rel_artifact] = digest
                artifact_sha256[rel_artifact] = digest

            blockers_summary[bid] = {
                "artifact_count": len(blocker_artifacts),
                "artifacts": dict(sorted(blocker_artifacts.items())),
                "phase_gate": phase_gate if isinstance(phase_gate, str) else "",
                "status": status if isinstance(status, str) else "",
            }

        # 4. Integridade semântica da matriz adversarial (epistemic_ladder, invariants, threats, logical_message_contracts).
        raw_ladder = matrix_doc.get("epistemic_ladder")
        if (
            not isinstance(raw_ladder, list)
            or not all(isinstance(item, str) for item in raw_ladder)
            or tuple(raw_ladder) != AGI_GO_EXPECTED_EPISTEMIC_LADDER
        ):
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                    f"{AGI_GO_MATRIX_REL.as_posix()}#epistemic_ladder deve ser "
                    f"exatamente {list(AGI_GO_EXPECTED_EPISTEMIC_LADDER)!r}, obtido {raw_ladder!r}",
                )
            )
        else:
            matrix_ladder = list(raw_ladder)

        verified_invariants = _validate_agi_go_closed_id_inventory(
            matrix_doc.get("invariants"),
            "invariants",
            AGI_GO_EXPECTED_INVARIANT_IDS,
            violations,
        )
        verified_threats = _validate_agi_go_closed_id_inventory(
            matrix_doc.get("threats"),
            "threats",
            AGI_GO_EXPECTED_THREAT_IDS,
            violations,
        )

        raw_logical = matrix_doc.get("logical_message_contracts")
        if not isinstance(raw_logical, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_logical
        ):
            violations.append(
                Violation(
                    "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                    f"lista `logical_message_contracts` ausente ou inválida em "
                    f"{AGI_GO_MATRIX_REL.as_posix()}",
                )
            )
        else:
            seen_contracts: set[str] = set()
            for contract_name in raw_logical:
                if contract_name in seen_contracts:
                    violations.append(
                        Violation(
                            "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                            f"contrato lógico duplicado em `logical_message_contracts`: "
                            f"{contract_name!r}",
                        )
                    )
                seen_contracts.add(contract_name)
            expected_contracts_set = set(AGI_GO_EXPECTED_LOGICAL_MESSAGE_CONTRACTS)
            missing_contracts = sorted(expected_contracts_set - seen_contracts)
            extra_contracts = sorted(seen_contracts - expected_contracts_set)
            if missing_contracts:
                violations.append(
                    Violation(
                        "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                        f"contrato(s) lógico(s) obrigatório(s) ausente(s) em "
                        f"`logical_message_contracts`: {missing_contracts}",
                    )
                )
            if extra_contracts:
                violations.append(
                    Violation(
                        "AGI_GO_F0_MATRIX_SEMANTIC_VIOLATION",
                        f"contrato(s) lógico(s) não registrado(s) em "
                        f"`logical_message_contracts`: {extra_contracts}",
                    )
                )
            verified_logical_contracts = len(seen_contracts & expected_contracts_set)

    # 5. Paridade epistemic_label <-> matrix.epistemic_ladder e contrato AACA em AGI-GO-EVIDENCE-REPLAY-001.
    evidence_schema_key = AGI_GO_EVIDENCE_REPLAY_SCHEMA_REL.as_posix()
    evidence_doc = loaded_schemas.get(evidence_schema_key)
    if evidence_doc is not None:
        props = evidence_doc.get("properties")
        epistemic_label_prop = props.get("epistemic_label") if isinstance(props, dict) else None
        enum_values = (
            epistemic_label_prop.get("enum") if isinstance(epistemic_label_prop, dict) else None
        )
        expected_ladder_list = (
            matrix_ladder if matrix_ladder is not None else list(AGI_GO_EXPECTED_EPISTEMIC_LADDER)
        )
        if (
            not isinstance(enum_values, list)
            or not all(isinstance(item, str) for item in enum_values)
            or enum_values != expected_ladder_list
            or tuple(enum_values) != AGI_GO_EXPECTED_EPISTEMIC_LADDER
        ):
            violations.append(
                Violation(
                    "AGI_GO_F0_EPISTEMIC_LADDER_PARITY_VIOLATION",
                    f"{evidence_schema_key}#properties.epistemic_label.enum "
                    f"deve corresponder 1:1 (ordem e conteúdo) a matrix.epistemic_ladder "
                    f"{list(AGI_GO_EXPECTED_EPISTEMIC_LADDER)!r}, obtido {enum_values!r}",
                )
            )

        evidence_meta = evidence_doc.get("x-aos-contract")
        aaca_mapping = (
            evidence_meta.get("aaca_epistemic_mapping") if isinstance(evidence_meta, dict) else None
        )
        if not isinstance(aaca_mapping, dict):
            violations.append(
                Violation(
                    "AGI_GO_F0_AACA_MAPPING_VIOLATION",
                    f"{evidence_schema_key}: bloco obrigatório "
                    "`x-aos-contract.aaca_epistemic_mapping` ausente ou inválido",
                )
            )
        else:
            aaca_mode_observed = aaca_mapping.get("mode")
            if aaca_mode_observed != AGI_GO_EXPECTED_AACA_MAPPING_MODE:
                violations.append(
                    Violation(
                        "AGI_GO_F0_AACA_MAPPING_VIOLATION",
                        f"{evidence_schema_key}#x-aos-contract.aaca_epistemic_mapping.mode deve "
                        f"ser {AGI_GO_EXPECTED_AACA_MAPPING_MODE!r}, obtido {aaca_mode_observed!r}",
                    )
                )
            auto_homolog = aaca_mapping.get("auto_homologation_allowed")
            if auto_homolog is not False:
                violations.append(
                    Violation(
                        "AGI_GO_F0_AACA_MAPPING_VIOLATION",
                        f"{evidence_schema_key}"
                        "#x-aos-contract.aaca_epistemic_mapping.auto_homologation_allowed "
                        f"deve ser false, obtido {auto_homolog!r}",
                    )
                )
            aaca_target_loop_observed = aaca_mapping.get("target_loop_id")
            if aaca_target_loop_observed != AGI_GO_EXPECTED_AACA_TARGET_LOOP_ID:
                violations.append(
                    Violation(
                        "AGI_GO_F0_AACA_MAPPING_VIOLATION",
                        f"{evidence_schema_key}"
                        "#x-aos-contract.aaca_epistemic_mapping.target_loop_id deve ser "
                        f"{AGI_GO_EXPECTED_AACA_TARGET_LOOP_ID!r}, obtido "
                        f"{aaca_target_loop_observed!r}",
                    )
                )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return VerificationReport(
        mode="agi_go_f0",
        passed=passed,
        status="VERIFIED_AGI_GO_F0" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=matrix_path.as_posix(),
        schema_sha256=matrix_sha256,
        violations=sorted_violations,
        agi_go_f0_summary={
            "aaca_mapping_mode": aaca_mode_observed,
            "aaca_target_loop_id": aaca_target_loop_observed,
            "all_blockers_count": verified_all_blockers_count,
            "all_blockers_expected": len(AGI_GO_ALL_BLOCKERS),
            "artifact_sha256": dict(sorted(artifact_sha256.items())),
            "blockers": blockers_summary,
            "epistemic_ladder_count": len(matrix_ladder) if matrix_ladder is not None else 0,
            "go_files": go_files,
            "go_files_count": len(go_files),
            "go_runtime_files_permitted": go_runtime_files_permitted,
            "matrix_path": AGI_GO_MATRIX_REL.as_posix(),
            "matrix_sha256": matrix_sha256,
            "resolved_immutable_refs_count": resolved_immutable_refs_count,
            "schema_sha256": dict(sorted(schema_digests.items())),
            "schemas_count": len(discovered_schemas),
            "schemas_expected": len(AGI_GO_F0_SCHEMAS),
            "verified_invariants_count": verified_invariants,
            "verified_logical_contracts_count": verified_logical_contracts,
            "verified_threats_count": verified_threats,
        },
    )


def compute_canonical_json_sha256(payload: Any) -> str:
    """Calcula SHA-256 determinístico (`sha256:<hex>`) sobre JSON canônico compacto UTF-8."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _load_post_g0_schemas(
    resolved_root: Path,
) -> tuple[dict[str, dict[str, Any]], dict[str, str], list[Violation]]:
    """Carrega em modo estrito os 8 schemas pós-G0 e retorna `(schemas, digests, violações)`."""
    schemas: dict[str, dict[str, Any]] = {}
    live_schema_digests: dict[str, str] = {}
    violations: list[Violation] = []
    for contract_id, rel_schema in POST_G0_CONTRACT_SCHEMAS.items():
        abs_schema = resolved_root / rel_schema
        try:
            schema_obj, live_digest = load_strict_json_file(abs_schema)
        except HomologationVerifierError as exc:
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_INVALID",
                    f"falha ao carregar schema {rel_schema}: {exc}",
                )
            )
            continue
        schemas[contract_id] = schema_obj
        live_schema_digests[rel_schema] = live_digest
    return schemas, live_schema_digests, violations


def verify_post_g0_fixtures_in_memory(
    corpus: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
    *,
    corpus_path: str,
    corpus_sha256: str,
    live_schema_digests: dict[str, str],
    initial_violations: Sequence[Violation] = (),
) -> VerificationReport:
    """Valida em modo fail-closed o corpus pós-G0 contra os 8 schemas carregados em memória."""
    violations: list[Violation] = list(initial_violations)

    # 1. Travas epistêmicas e metadados fechados do corpus.
    for key, expected_val in EXPECTED_POST_G0_CORPUS_TOP_LOCKS.items():
        observed = corpus.get(key)
        if observed != expected_val:
            violations.append(
                Violation(
                    "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                    f"campo obrigatório {key!r} divergente no corpus pós-G0: "
                    f"esperado {expected_val!r}, obtido {observed!r}",
                )
            )

    micro_note = corpus.get("future_microkernel_research")
    if (
        not isinstance(micro_note, str)
        or "seL4" not in micro_note
        or "AOS-MICROKERNEL" not in micro_note
    ):
        violations.append(
            Violation(
                "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                "corpus.future_microkernel_research deve preservar seL4 em AOS-MICROKERNEL",
            )
        )

    raw_ep_locks = corpus.get("epistemic_locks")
    ep_locks: dict[str, Any] = raw_ep_locks if isinstance(raw_ep_locks, dict) else {}
    if not isinstance(raw_ep_locks, dict):
        violations.append(
            Violation(
                "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                "bloco obrigatório epistemic_locks ausente ou inválido no corpus pós-G0",
            )
        )
    else:
        for key, expected_val in EXPECTED_POST_G0_CORPUS_LOCKS.items():
            observed = ep_locks.get(key)
            if observed != expected_val:
                violations.append(
                    Violation(
                        "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                        f"campo obrigatório epistemic_locks.{key!r} divergente no corpus pós-G0: "
                        f"esperado {expected_val!r}, obtido {observed!r}",
                    )
                )

    # 2. Validação Draft 2020-12, fechamento de objetos, travas x-aos-contract e digests SHA-256.
    canonical_digests = corpus.get("canonical_digests")
    declared_schema_digests = (
        canonical_digests.get("schema_sha256")
        if isinstance(canonical_digests, dict)
        and isinstance(canonical_digests.get("schema_sha256"), dict)
        else {}
    )
    if set(declared_schema_digests.keys()) != set(POST_G0_CONTRACT_SCHEMAS.values()):
        violations.append(
            Violation(
                "POST_G0_SCHEMA_DIGEST_MISMATCH",
                "canonical_digests.schema_sha256 deve listar exatamente os 8 schemas pós-G0",
            )
        )

    validators: dict[str, Draft202012Validator] = {}
    schema_declared_fixtures: dict[str, tuple[str, ...]] = {}
    for contract_id, rel_schema in POST_G0_CONTRACT_SCHEMAS.items():
        schema_obj = schemas.get(contract_id)
        if not isinstance(schema_obj, dict):
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_INVALID",
                    f"schema ausente para contrato obrigatório: {contract_id}",
                )
            )
            schema_declared_fixtures[contract_id] = ()
            continue

        live_digest = live_schema_digests.get(rel_schema)
        declared_digest = declared_schema_digests.get(rel_schema)
        if declared_digest != live_digest:
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_DIGEST_MISMATCH",
                    f"digest SHA-256 divergente para {rel_schema}: "
                    f"declarado={declared_digest!r}, calculado={live_digest!r}",
                )
            )

        if schema_obj.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_INVALID",
                    f"{rel_schema}: $schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}",
                )
            )
        try:
            Draft202012Validator.check_schema(schema_obj)
        except SchemaError as exc:
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_INVALID",
                    f"{rel_schema}: schema Draft 2020-12 inválido: {exc.message}",
                )
            )
            schema_declared_fixtures[contract_id] = ()
            continue

        _check_all_object_nodes_closed(schema_obj, f"/{contract_id}", violations)

        meta = schema_obj.get("x-aos-contract")
        if not isinstance(meta, dict):
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_INVALID",
                    f"{contract_id}: metadado obrigatório x-aos-contract ausente ou inválido",
                )
            )
            schema_declared_fixtures[contract_id] = ()
        else:
            if meta.get("contract_id") != contract_id:
                violations.append(
                    Violation(
                        "POST_G0_CONTRACT_COVERAGE_INVALID",
                        f"{contract_id}: x-aos-contract.contract_id divergente: "
                        f"obtido {meta.get('contract_id')!r}",
                    )
                )
            if meta.get("epistemic_status") != "SPECIFIED_DRAFT":
                violations.append(
                    Violation(
                        "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                        f"{contract_id}: epistemic_status deve ser 'SPECIFIED_DRAFT', "
                        f"obtido {meta.get('epistemic_status')!r}",
                    )
                )
            if meta.get("substrate") != CANONICAL_SUBSTRATE:
                violations.append(
                    Violation(
                        "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                        f"{contract_id}: substrate deve ser {CANONICAL_SUBSTRATE!r}, "
                        f"obtido {meta.get('substrate')!r}",
                    )
                )
            schema_micro = meta.get("future_microkernel_research")
            if (
                not isinstance(schema_micro, str)
                or "seL4" not in schema_micro
                or "AOS-MICROKERNEL" not in schema_micro
            ):
                violations.append(
                    Violation(
                        "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                        f"{contract_id}: future_microkernel_research deve manter seL4 em AOS-MICROKERNEL",
                    )
                )
            if contract_id in POST_G0_WAVE_2_TO_4_CONTRACTS:
                if meta.get("implementation_status") != "NOT_AUTHORIZED":
                    violations.append(
                        Violation(
                            "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                            f"{contract_id}: implementation_status deve ser 'NOT_AUTHORIZED', "
                            f"obtido {meta.get('implementation_status')!r}",
                        )
                    )
                if meta.get("freeze_status") != "FREEZE_NOT_AUTHORIZED":
                    violations.append(
                        Violation(
                            "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                            f"{contract_id}: freeze_status deve ser 'FREEZE_NOT_AUTHORIZED', "
                            f"obtido {meta.get('freeze_status')!r}",
                        )
                    )
            if contract_id == "AOS-EVIDENCE-001":
                if meta.get("pref_pei_epistemic_lock") != PREF_PEI_DISCLAIMER:
                    violations.append(
                        Violation(
                            "POST_G0_EPISTEMIC_LOCK_VIOLATED",
                            f"{contract_id}: pref_pei_epistemic_lock divergente da trava literal PREF/PEI",
                        )
                    )
            raw_fx = meta.get("fixtures")
            if (
                not isinstance(raw_fx, list)
                or not raw_fx
                or not all(isinstance(item, str) for item in raw_fx)
            ):
                violations.append(
                    Violation(
                        "POST_G0_CONTRACT_FIXTURE_CATALOG_MISMATCH",
                        f"{contract_id}: x-aos-contract.fixtures deve ser lista não vazia de strings",
                    )
                )
                schema_declared_fixtures[contract_id] = ()
            else:
                schema_declared_fixtures[contract_id] = tuple(raw_fx)

        validators[contract_id] = Draft202012Validator(schema_obj)

    # 3. Paridade do catálogo fechado de contratos e `declared_fixtures` vs `x-aos-contract.fixtures`.
    raw_contracts = corpus.get("contracts")
    expected_contracts = list(POST_G0_CONTRACT_SCHEMAS.keys())
    declared_contracts: list[str] = []
    if isinstance(raw_contracts, list):
        for entry in raw_contracts:
            if not isinstance(entry, dict):
                continue
            cid = entry.get("contract_id")
            if isinstance(cid, str):
                declared_contracts.append(cid)
            if isinstance(cid, str) and cid in POST_G0_CONTRACT_SCHEMAS:
                declared_fx = entry.get("declared_fixtures")
                expected_fx = schema_declared_fixtures.get(cid, ())
                if not isinstance(declared_fx, list) or tuple(declared_fx) != expected_fx:
                    violations.append(
                        Violation(
                            "POST_G0_CONTRACT_FIXTURE_CATALOG_MISMATCH",
                            f"{cid}: declared_fixtures no corpus diverge de "
                            f"x-aos-contract.fixtures (esperado {list(expected_fx)}, "
                            f"obtido {declared_fx!r})",
                        )
                    )
    if declared_contracts != expected_contracts:
        violations.append(
            Violation(
                "POST_G0_CONTRACT_COVERAGE_INVALID",
                f"contracts divergente: esperado {expected_contracts!r}, "
                f"obtido {declared_contracts!r}",
            )
        )

    declared_fixture_catalog = corpus.get("fixture_catalog")
    if (
        not isinstance(declared_fixture_catalog, list)
        or tuple(declared_fixture_catalog) != REQUIRED_FIXTURES
    ):
        violations.append(
            Violation(
                "POST_G0_FIXTURE_COVERAGE_INVALID",
                "fixture_catalog deve listar exatamente AOS-FX-001..040 em ordem canônica",
            )
        )

    # 4. Cobertura fechada AOS-FX-001..040, pares (contract_id, fixture_id) e validação cruzada.
    raw_cases = corpus.get("cases")
    seen_fixture_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    seen_case_ids: set[str] = set()
    pos_by_contract: dict[str, int] = {cid: 0 for cid in POST_G0_CONTRACT_SCHEMAS}
    neg_by_contract: dict[str, int] = {cid: 0 for cid in POST_G0_CONTRACT_SCHEMAS}
    cases_total = 0
    cases_passed = 0
    cases_failed = 0

    if not isinstance(raw_cases, list) or len(raw_cases) == 0:
        violations.append(
            Violation(
                "POST_G0_FIXTURE_COVERAGE_INVALID",
                "campo cases ausente ou vazio no corpus pós-G0",
            )
        )
    else:
        for case_idx, case in enumerate(raw_cases):
            cases_total += 1
            if not isinstance(case, dict):
                cases_failed += 1
                violations.append(
                    Violation(
                        "POST_G0_EXPECTATION_MISMATCH",
                        f"cases[{case_idx}] deve ser objeto JSON",
                    )
                )
                continue

            case_id = case.get("case_id")
            contract_id = case.get("contract_id")
            schema_path_rel = case.get("schema_path")
            fid = case.get("fixture_id")
            expected_valid = case.get("expected_valid")
            declared_payload_sha = case.get("payload_sha256")
            payload = case.get("payload")

            case_ok = True
            if not _is_non_empty_str(case_id):
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_FIXTURE_COVERAGE_INVALID",
                        f"cases[{case_idx}] sem case_id válido",
                    )
                )
            elif case_id in seen_case_ids:
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_FIXTURE_COVERAGE_INVALID",
                        f"case_id duplicado no corpus pós-G0: {case_id}",
                    )
                )
            else:
                seen_case_ids.add(case_id)

            if not isinstance(fid, str) or fid not in REQUIRED_FIXTURES:
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_FIXTURE_COVERAGE_INVALID",
                        f"case {case_id!r} declara fixture_id inválido: {fid!r}",
                    )
                )
            else:
                seen_fixture_ids.add(fid)

            if not isinstance(contract_id, str) or contract_id not in POST_G0_CONTRACT_SCHEMAS:
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_CONTRACT_COVERAGE_INVALID",
                        f"case {case_id!r} declara contract_id desconhecido: {contract_id!r}",
                    )
                )
                cases_failed += 1
                continue

            if isinstance(fid, str) and fid in REQUIRED_FIXTURES:
                if fid not in schema_declared_fixtures.get(contract_id, ()):
                    case_ok = False
                    violations.append(
                        Violation(
                            "POST_G0_CONTRACT_FIXTURE_CATALOG_MISMATCH",
                            f"case {case_id!r}: fixture {fid} não declarada em "
                            f"{contract_id} x-aos-contract.fixtures",
                        )
                    )
                else:
                    seen_pairs.add((contract_id, fid))

            if schema_path_rel != POST_G0_CONTRACT_SCHEMAS[contract_id]:
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_SCHEMA_INVALID",
                        f"case {case_id!r}: schema_path {schema_path_rel!r} diverge de "
                        f"{POST_G0_CONTRACT_SCHEMAS[contract_id]!r}",
                    )
                )

            if not isinstance(expected_valid, bool):
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_EXPECTATION_MISMATCH",
                        f"case {case_id!r}: expected_valid deve ser booleano",
                    )
                )
                cases_failed += 1
                continue

            if not isinstance(payload, dict):
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_EXPECTATION_MISMATCH",
                        f"case {case_id!r}: payload deve ser objeto JSON",
                    )
                )
                cases_failed += 1
                continue

            computed_payload_sha = compute_canonical_json_sha256(payload)
            if not _is_valid_sha256_prefixed(declared_payload_sha) or (
                declared_payload_sha != computed_payload_sha
            ):
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_DIGEST_MISMATCH",
                        f"case {case_id!r}: payload_sha256 divergente "
                        f"(declarado={declared_payload_sha!r}, calculado={computed_payload_sha!r})",
                    )
                )

            validator = validators.get(contract_id)
            if validator is None:
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_SCHEMA_INVALID",
                        f"case {case_id!r}: validador ausente para {contract_id}",
                    )
                )
            else:
                observed_valid = validator.is_valid(payload)
                if observed_valid != expected_valid:
                    case_ok = False
                    violations.append(
                        Violation(
                            "POST_G0_EXPECTATION_MISMATCH",
                            f"case {case_id!r} ({contract_id}): esperado expected_valid="
                            f"{expected_valid}, obtido {observed_valid}",
                        )
                    )

            if expected_valid:
                pos_by_contract[contract_id] += 1
            else:
                neg_by_contract[contract_id] += 1

            if case_ok:
                cases_passed += 1
            else:
                cases_failed += 1

    if seen_fixture_ids != set(REQUIRED_FIXTURES):
        missing = sorted(set(REQUIRED_FIXTURES) - seen_fixture_ids)
        violations.append(
            Violation(
                "POST_G0_FIXTURE_COVERAGE_INVALID",
                "cobertura canônica AOS-FX-001..040 incompleta: "
                f"observadas={len(seen_fixture_ids)}, ausentes={missing}",
            )
        )

    if corpus.get("total_cases") != cases_total:
        violations.append(
            Violation(
                "POST_G0_FIXTURE_COVERAGE_INVALID",
                f"total_cases declarado ({corpus.get('total_cases')!r}) diverge do observado ({cases_total})",
            )
        )

    for contract_id in POST_G0_CONTRACT_SCHEMAS:
        if pos_by_contract[contract_id] == 0 or neg_by_contract[contract_id] == 0:
            violations.append(
                Violation(
                    "POST_G0_CONTRACT_COVERAGE_INVALID",
                    f"contrato {contract_id} exige casos positivos e negativos "
                    f"(pos={pos_by_contract[contract_id]}, neg={neg_by_contract[contract_id]})",
                )
            )
        for declared_fx in schema_declared_fixtures.get(contract_id, ()):
            if (contract_id, declared_fx) not in seen_pairs:
                violations.append(
                    Violation(
                        "POST_G0_FIXTURE_COVERAGE_INVALID",
                        f"par obrigatório ({contract_id}, {declared_fx}) sem caso em corpus.cases",
                    )
                )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0 and cases_failed == 0
    return VerificationReport(
        mode="post_g0_fixtures",
        passed=passed,
        status="VERIFIED_POST_G0_FIXTURES" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=corpus_path,
        schema_sha256=corpus_sha256,
        violations=sorted_violations,
        post_g0_fixtures_summary={
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": cases_total,
            "contract_case_counts": {
                cid: {"negative": neg_by_contract[cid], "positive": pos_by_contract[cid]}
                for cid in sorted(POST_G0_CONTRACT_SCHEMAS)
            },
            "corpus_path": DEFAULT_POST_G0_FIXTURES_REL.as_posix(),
            "corpus_sha256": corpus_sha256,
            "epistemic_status": ep_locks.get("epistemic_status"),
            "fixtures_count": len(seen_fixture_ids),
            "fixtures_expected": len(REQUIRED_FIXTURES),
            "freeze_status": ep_locks.get("freeze_status"),
            "homologation_status": ep_locks.get("homologation_status"),
            "implementation_status": ep_locks.get("implementation_status"),
            "schema_sha256": dict(sorted(live_schema_digests.items())),
        },
    )


def verify_post_g0_fixtures(
    repo_root: Path,
    fixtures_path: Path | None = None,
) -> VerificationReport:
    """Valida em modo fail-closed o corpus canônico pós-G0 (`AOS-FX-001..040`, 8 contratos)."""
    resolved_root = repo_root.resolve()
    if not resolved_root.is_dir():
        raise HomologationVerifierError(
            "POST_G0_REPO_ROOT_INVALID",
            f"raiz de repositório ausente ou inválida: {repo_root.as_posix()}",
        )

    target_fixtures = (
        fixtures_path.resolve()
        if fixtures_path is not None
        else (resolved_root / DEFAULT_POST_G0_FIXTURES_REL)
    )
    corpus, corpus_sha256 = load_strict_json_file(target_fixtures)
    schemas, live_schema_digests, schema_load_violations = _load_post_g0_schemas(resolved_root)
    return verify_post_g0_fixtures_in_memory(
        corpus,
        schemas,
        corpus_path=target_fixtures.as_posix(),
        corpus_sha256=corpus_sha256,
        live_schema_digests=live_schema_digests,
        initial_violations=schema_load_violations,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed do pacote "
            "AOS-HOMOLOGATION-PACKAGE-v0.1 (compatível com python3 -O)."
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
        help="Caminho opcional para AOS-HOMOLOGATION-PACKAGE-v0.1.schema.json.",
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida apenas o schema fechado Draft 2020-12 (modo padrão se --report for omitido).",
    )
    parser.add_argument(
        "--report",
        type=Path,
        default=None,
        help="Caminho para arquivo JSON de envelope HOMOLOGATION-REPORT a validar.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline (fail-closed) sobre o schema "
            "e vetores positivos/negativos de HOMOLOGATION-REPORT."
        ),
    )
    parser.add_argument(
        "--check-agi-go-f0",
        action="store_true",
        help=(
            "Executa verificação opcional somente leitura da Fase F0 do AGI-GO "
            "(inventário dos 8 schemas AGI-GO-*, trava .go == 0 e hashes SHA-256 "
            "dos artefatos de AGI-GO-B01..B05)."
        ),
    )
    parser.add_argument(
        "--verify-post-g0-fixtures",
        action="store_true",
        help=(
            "Valida em modo fail-closed o corpus canônico pós-G0 "
            "(docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json, AOS-FX-001..040) "
            "com Draft202012Validator e digests SHA-256 determinísticos."
        ),
    )
    parser.add_argument(
        "--post-g0-fixtures",
        type=Path,
        default=None,
        help="Caminho opcional para o corpus JSON de fixtures pós-G0.",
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
    if args.verify_post_g0_fixtures:
        mode = "post_g0_fixtures"
    elif args.check_agi_go_f0:
        mode = "agi_go_f0"
    elif args.self_test:
        mode = "self_test"
    elif args.report is not None and not args.check_schema:
        mode = "report"
    else:
        mode = "schema_only"

    try:
        if args.verify_post_g0_fixtures:
            if (
                args.check_agi_go_f0
                or args.self_test
                or args.report is not None
                or args.check_schema
                or args.schema is not None
            ):
                raise HomologationVerifierError(
                    "CLI_ARGUMENT_CONFLICT",
                    "--verify-post-g0-fixtures não pode ser combinado com --check-agi-go-f0, "
                    "--self-test, --report, --check-schema ou --schema",
                )
            report = verify_post_g0_fixtures(args.repo_root, fixtures_path=args.post_g0_fixtures)
        elif args.check_agi_go_f0:
            if (
                args.self_test
                or args.report is not None
                or args.check_schema
                or args.schema is not None
                or args.post_g0_fixtures is not None
            ):
                raise HomologationVerifierError(
                    "CLI_ARGUMENT_CONFLICT",
                    "--check-agi-go-f0 não pode ser combinado com --self-test, "
                    "--report, --check-schema, --schema ou --post-g0-fixtures",
                )
            report = verify_agi_go_f0(args.repo_root)
        elif args.self_test:
            if args.report is not None or args.check_schema or args.post_g0_fixtures is not None:
                raise HomologationVerifierError(
                    "CLI_ARGUMENT_CONFLICT",
                    "--self-test não pode ser combinado com --report, --check-schema ou --post-g0-fixtures",
                )
            report = run_self_test(schema_path, repo_root=args.repo_root)
        elif args.report is not None and args.check_schema:
            raise HomologationVerifierError(
                "CLI_ARGUMENT_CONFLICT",
                "--report não pode ser combinado com --check-schema",
            )
        elif args.report is not None:
            report = verify_report_file(args.report, schema_path)
        else:
            report = verify_schema_file(schema_path)
    except HomologationVerifierError as exc:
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
