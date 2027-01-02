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
import math
import re
import sys
import unicodedata
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator
from jsonschema.exceptions import SchemaError, ValidationError

_SCRIPTS_DIR = Path(__file__).resolve().parent
if str(_SCRIPTS_DIR) not in sys.path:
    sys.path.insert(0, str(_SCRIPTS_DIR))

import verify_agi_go_f0_readiness as agi_go_f0_ssot  # noqa: E402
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

CODE_READ_ONLY_CONTRACT_REF_INVALID = "READ_ONLY_CONTRACT_REF_INVALID"
EXPECTED_READ_ONLY_CONTRACT_REFERENCES: tuple[dict[str, Any], ...] = (
    {
        "contract_id": "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1",
        "short_id": "ASFC-v0.1",
        "delta_id": "RA-01.2",
        "version": "0.1.0",
        "schema_path": "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json",
        "schema_id": (
            "https://arkhe.computer/schemas/aos/v0.1/"
            "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
        ),
        "relation": "READ_ONLY_REFERENCE",
        "target_gate_g0_path": (
            "x-arkhe-contract",
            "ra_01_2_traceability_matrix",
            "gate_g0_mutation_allowed",
        ),
    },
    {
        "contract_id": "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1",
        "short_id": "ERSC-v0.1",
        "version": "0.1.0",
        "delta_id": None,
        "schema_path": "docs/contracts/ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json",
        "schema_id": (
            "https://arkhe.computer/schemas/aos/v0.1/"
            "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1.schema.json"
        ),
        "relation": "READ_ONLY_REFERENCE",
        "target_gate_g0_path": (
            "x-arkhe-contract",
            "readonly_contract_refs",
            "gate_g0_mutation_allowed",
        ),
    },
)

SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")

AGI_GO_MATRIX_REL = agi_go_f0_ssot.ADVERSARIAL_MATRIX_REL
AGI_GO_F0_SCHEMAS: tuple[str, ...] = agi_go_f0_ssot.EXPECTED_AGI_GO_SCHEMAS
AGI_GO_F0_BLOCKERS: tuple[str, ...] = agi_go_f0_ssot.EXPECTED_F0_BLOCKER_IDS

AGI_GO_F0_SSOT_VIOLATION_CODE_MAP: dict[str, str] = {
    "AACA_MAPPING_CONTRACT_VIOLATION": "AGI_GO_F0_AACA_MAPPING_CONTRACT_VIOLATION",
    "BLOCKER_INVENTORY_MISMATCH": "AGI_GO_F0_BLOCKER_INVENTORY_MISMATCH",
    "BLOCKER_PREMATURE_PROMOTION": "AGI_GO_F0_BLOCKER_PREMATURE_PROMOTION",
    "DEPENDENCY_MISSING": "AGI_GO_F0_DEPENDENCY_MISSING",
    "EPISTEMIC_LADDER_PARITY_VIOLATION": "AGI_GO_F0_EPISTEMIC_LADDER_PARITY_VIOLATION",
    "EPISTEMIC_LOCK_VIOLATION": "AGI_GO_F0_EPISTEMIC_LOCK_VIOLATED",
    "GO_SOURCE_FILE_FORBIDDEN": "AGI_GO_F0_GO_FILES_FORBIDDEN",
    "IMMUTABLE_REF_UNRESOLVED": "AGI_GO_F0_IMMUTABLE_REF_UNRESOLVED",
    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION": "AGI_GO_F0_MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
    "REQUIRED_ARTIFACT_MISSING": "AGI_GO_F0_ARTIFACT_MISSING",
    "SCHEMA_INVENTORY_MISMATCH": "AGI_GO_F0_SCHEMA_INVENTORY_MISMATCH",
    "SCHEMA_METADATA_MISMATCH": "AGI_GO_F0_SCHEMA_METADATA_MISMATCH",
    "SCHEMA_VALIDATION_FAILED": "AGI_GO_F0_SCHEMA_INVALID",
}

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


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_non_empty_str(value: Any) -> bool:
    return isinstance(value, str) and bool(value.strip()) and not _contains_control_chars(value)


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return (
        isinstance(value, str)
        and not _contains_control_chars(value)
        and bool(SHA256_PREFIXED_RE.fullmatch(value))
    )


def _reject_non_finite_constant(token: str) -> Any:
    raise HomologationVerifierError(
        "SCHEMA_VALIDATION_FAILED",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _parse_finite_float(token: str) -> float:
    value = float(token)
    if not math.isfinite(value):
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"overflow IEEE-754 ou número não finito proibido em JSON: {token!r}",
        )
    return value


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in out:
            raise HomologationVerifierError(
                "SCHEMA_VALIDATION_FAILED",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise HomologationVerifierError(
                "SCHEMA_VALIDATION_FAILED",
                f"colisão Unicode NFC entre chaves JSON detectada (fail-closed): "
                f"{seen_nfc[nfc_key]!r} e {key!r}",
            )
        seen_nfc[nfc_key] = key
        out[key] = value
    return out


def _reject_utf8_surrogates_iterative(root: Any) -> None:
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise HomologationVerifierError(
                    "SCHEMA_VALIDATION_FAILED",
                    f"surrogate UTF-8 proibido detectado em string JSON (fail-closed): {exc}",
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict_json(raw: str) -> Any:
    """Decodifica JSON estrito AACA/F0.1 (duplicatas, NFC, não-finitos/overflow e surrogates UTF-8)."""
    if not isinstance(raw, str):
        raise HomologationVerifierError("SCHEMA_VALIDATION_FAILED", "entrada JSON deve ser str")
    try:
        raw.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"surrogate UTF-8 proibido detectado em entrada JSON (fail-closed): {exc}",
        ) from exc
    try:
        parsed = json.loads(
            raw,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise HomologationVerifierError(
            "SCHEMA_VALIDATION_FAILED",
            f"JSON inválido: {exc}",
        ) from exc
    _reject_utf8_surrogates_iterative(parsed)
    return parsed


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


def _extract_nested_value(mapping: dict[str, Any], path: tuple[str, ...]) -> Any:
    current: Any = mapping
    for key in path:
        if not isinstance(current, dict):
            return None
        current = current.get(key)
    return current


def validate_read_only_contract_references(
    schema: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> list[Violation]:
    """Valida em modo fail-closed `x-aos-contract.read_only_contract_references` (`ASFC-v0.1`, `ERSC-v0.1`)."""
    violations: list[Violation] = []
    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        return violations

    ro_refs = meta.get("read_only_contract_references")
    if not isinstance(ro_refs, dict):
        violations.append(
            Violation(
                CODE_READ_ONLY_CONTRACT_REF_INVALID,
                "bloco obrigatório x-aos-contract.read_only_contract_references ausente ou inválido",
            )
        )
        return violations

    if ro_refs.get("gate_g0_mutation_allowed") is not False:
        violations.append(
            Violation(
                CODE_READ_ONLY_CONTRACT_REF_INVALID,
                "x-aos-contract.read_only_contract_references.gate_g0_mutation_allowed deve ser false",
            )
        )

    raw_contracts = ro_refs.get("contracts")
    if not isinstance(raw_contracts, list) or len(raw_contracts) != len(
        EXPECTED_READ_ONLY_CONTRACT_REFERENCES
    ):
        violations.append(
            Violation(
                CODE_READ_ONLY_CONTRACT_REF_INVALID,
                "x-aos-contract.read_only_contract_references.contracts deve listar exatamente "
                f"{len(EXPECTED_READ_ONLY_CONTRACT_REFERENCES)} referências somente-leitura "
                "(ASFC-v0.1 e ERSC-v0.1)",
            )
        )
        return violations

    entries_by_id: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_contracts):
        if not isinstance(entry, dict):
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"read_only_contract_references.contracts[{idx}] deve ser um objeto JSON",
                )
            )
            continue
        cid = entry.get("contract_id")
        if not isinstance(cid, str) or not cid:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"read_only_contract_references.contracts[{idx}].contract_id ausente ou inválido",
                )
            )
            continue
        if cid in entries_by_id:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"contract_id duplicado em read_only_contract_references: {cid!r}",
                )
            )
            continue
        entries_by_id[cid] = entry

    effective_root = (
        repo_root.resolve() if repo_root is not None else Path(__file__).resolve().parents[1]
    )

    for expected in EXPECTED_READ_ONLY_CONTRACT_REFERENCES:
        cid = expected["contract_id"]
        entry = entries_by_id.get(cid)
        if entry is None:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"referência somente-leitura obrigatória ausente para {cid!r}",
                )
            )
            continue

        for scalar_key in ("short_id", "version", "schema_path", "schema_id", "relation"):
            if entry.get(scalar_key) != expected[scalar_key]:
                violations.append(
                    Violation(
                        CODE_READ_ONLY_CONTRACT_REF_INVALID,
                        f"read_only_contract_references[{cid}].{scalar_key} divergente: "
                        f"esperado {expected[scalar_key]!r}, obtido {entry.get(scalar_key)!r}",
                    )
                )

        if expected["delta_id"] is not None and entry.get("delta_id") != expected["delta_id"]:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"read_only_contract_references[{cid}].delta_id divergente: "
                    f"esperado {expected['delta_id']!r}, obtido {entry.get('delta_id')!r}",
                )
            )

        if entry.get("gate_g0_mutation_allowed") is not False:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"read_only_contract_references[{cid}].gate_g0_mutation_allowed deve ser false",
                )
            )

        declared_rel_path = entry.get("schema_path")
        if not isinstance(declared_rel_path, str) or not declared_rel_path:
            continue
        target_path = effective_root / declared_rel_path
        if not target_path.is_file():
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"arquivo de schema referenciado ausente em disco: {declared_rel_path!r}",
                )
            )
            continue

        try:
            target_schema, _ = load_strict_json_file(target_path)
        except HomologationVerifierError as exc:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"falha ao carregar schema referenciado {declared_rel_path!r}: {exc}",
                )
            )
            continue

        if target_schema.get("$id") != expected["schema_id"]:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"$id divergente no schema alvo {declared_rel_path!r}: "
                    f"esperado {expected['schema_id']!r}, obtido {target_schema.get('$id')!r}",
                )
            )

        target_meta = target_schema.get("x-arkhe-contract")
        if not isinstance(target_meta, dict):
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"bloco x-arkhe-contract ausente no schema alvo {declared_rel_path!r}",
                )
            )
            continue

        if target_meta.get("contract_id") != cid:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"contract_id divergente no schema alvo {declared_rel_path!r}: "
                    f"esperado {cid!r}, obtido {target_meta.get('contract_id')!r}",
                )
            )
        if target_meta.get("short_id") != expected["short_id"]:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"short_id divergente no schema alvo {declared_rel_path!r}: "
                    f"esperado {expected['short_id']!r}, obtido {target_meta.get('short_id')!r}",
                )
            )
        if target_meta.get("version") != expected["version"]:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"versão divergente no schema alvo {declared_rel_path!r}: "
                    f"esperado {expected['version']!r}, obtido {target_meta.get('version')!r}",
                )
            )

        target_gate_g0 = _extract_nested_value(target_schema, expected["target_gate_g0_path"])
        if target_gate_g0 is not False:
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"schema alvo {declared_rel_path!r} deve fixar gate_g0_mutation_allowed=false "
                    f"(obtido {target_gate_g0!r})",
                )
            )

    return violations


def validate_schema_contract(
    schema: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> list[Violation]:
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

    violations.extend(validate_read_only_contract_references(schema, repo_root=repo_root))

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
    repo_root: Path | None = None,
) -> VerificationReport:
    """Valida um envelope `HOMOLOGATION-REPORT` contra o schema e regras semânticas fail-closed."""
    violations: list[Violation] = list(validate_schema_contract(schema, repo_root=repo_root))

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

    # 2. Identificador de relatório e digest canônico do envelope (sem caracteres de controle).
    report_id = report.get("report_id")
    if not _is_non_empty_str(report_id):
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                "report_id deve ser string não vazia em linha única sem caracteres de controle",
            )
        )

    report_digest = report.get("report_digest")
    if not _is_valid_sha256_prefixed(report_digest):
        violations.append(
            Violation(
                "MISSING_EVIDENCE_SHA256",
                r"report_digest deve obedecer ao formato canônico \Asha256:[0-9a-f]{64}\Z sem caracteres de controle",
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
        if not _is_non_empty_str(exec_id):
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    "independent_verification.executor_identity deve ser string não vazia "
                    "em linha única sem caracteres de controle",
                )
            )
        if not _is_non_empty_str(verifier_id):
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    "independent_verification.verifier_identity deve ser string não vazia "
                    "em linha única sem caracteres de controle",
                )
            )
        if (
            isinstance(exec_id, str)
            and bool(exec_id.strip())
            and isinstance(verifier_id, str)
            and bool(verifier_id.strip())
        ):
            if exec_id.strip().casefold() == verifier_id.strip().casefold():
                violations.append(
                    Violation(
                        "SELF_ATTESTATION_DETECTED",
                        "auto-atestação proibida no Gate G12: "
                        "verifier_identity deve diferir de executor_identity",
                    )
                )
        ev_bundle_sha = indep.get("evidence_bundle_sha256")
        if ev_bundle_sha is not None and not _is_valid_sha256_prefixed(ev_bundle_sha):
            violations.append(
                Violation(
                    "MISSING_EVIDENCE_SHA256",
                    "independent_verification.evidence_bundle_sha256 deve obedecer ao formato "
                    r"canônico \Asha256:[0-9a-f]{64}\Z sem caracteres de controle",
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
        hom_ref = epistemic.get("homologation_report_ref")
        if hom_ref is not None and not _is_non_empty_str(hom_ref):
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    "epistemic_boundaries.homologation_report_ref não pode conter caracteres "
                    "de controle ou ser vazio",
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
            gate_ev_sha = item.get("evidence_sha256")
            if gate_ev_sha is not None and not _is_valid_sha256_prefixed(gate_ev_sha):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"gate {gid!r} declara evidence_sha256 inválido ou com caractere de "
                        "controle",
                    )
                )
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                gate_ev_sha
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
            ac_ev_sha = item.get("evidence_sha256")
            if ac_ev_sha is not None and not _is_valid_sha256_prefixed(ac_ev_sha):
                violations.append(
                    Violation(
                        "MISSING_EVIDENCE_SHA256",
                        f"critério {cid!r} declara evidence_sha256 inválido ou com caractere de "
                        "controle",
                    )
                )
            if item.get("status") == "VERIFIED_IN_SCOPE" and not _is_valid_sha256_prefixed(
                ac_ev_sha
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


def verify_schema_file(
    schema_path: Path,
    *,
    repo_root: Path | None = None,
) -> VerificationReport:
    """Valida apenas o schema fechado Draft 2020-12 do pacote de homologação."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    violations = _dedupe_and_sort_violations(validate_schema_contract(schema, repo_root=repo_root))
    passed = len(violations) == 0
    return VerificationReport(
        mode="schema_only",
        passed=passed,
        status="VERIFIED_SCHEMA" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=violations,
    )


def verify_report_file(
    report_path: Path,
    schema_path: Path,
    *,
    repo_root: Path | None = None,
) -> VerificationReport:
    """Carrega e valida um arquivo JSON de envelope `HOMOLOGATION-REPORT`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    report, _ = load_strict_json_file(report_path)
    return verify_homologation_report(
        schema,
        report,
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        repo_root=repo_root,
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

    def _report_id_trailing_newline(doc: dict[str, Any]) -> None:
        doc["report_id"] = doc["report_id"] + "\n"

    def _executor_identity_trailing_newline(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["executor_identity"] = (
            doc["independent_verification"]["executor_identity"] + "\n"
        )

    def _verifier_identity_trailing_newline(doc: dict[str, Any]) -> None:
        doc["independent_verification"]["verifier_identity"] = (
            doc["independent_verification"]["verifier_identity"] + "\n"
        )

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

    def _trailing_nl_report_digest(doc: dict[str, Any]) -> None:
        doc["report_digest"] = f"{doc['report_digest']}\n"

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
        (
            "negative_trailing_newline_report_digest",
            True,
            False,
            "MISSING_EVIDENCE_SHA256",
            _trailing_nl_report_digest,
        ),
        (
            "negative_report_id_trailing_newline",
            True,
            False,
            "SCHEMA_VALIDATION_FAILED",
            _report_id_trailing_newline,
        ),
        (
            "negative_executor_identity_trailing_newline",
            True,
            False,
            "SCHEMA_VALIDATION_FAILED",
            _executor_identity_trailing_newline,
        ),
        (
            "negative_verifier_identity_trailing_newline",
            True,
            False,
            "SCHEMA_VALIDATION_FAILED",
            _verifier_identity_trailing_newline,
        ),
    )


def run_self_test(schema_path: Path, *, repo_root: Path | None = None) -> VerificationReport:
    """Executa autoteste determinístico offline e fail-closed sem uso de `assert`."""
    schema, schema_sha256 = load_strict_json_file(schema_path)
    effective_root = repo_root if repo_root is not None else schema_path.resolve().parents[2]
    violations = list(validate_schema_contract(schema, repo_root=effective_root))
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
            repo_root=effective_root,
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

    # Mutações negativas de read_only_contract_references (ASFC-v0.1 e ERSC-v0.1).
    def _ro_remove_ersc(mut_schema: dict[str, Any]) -> None:
        contracts = mut_schema["x-aos-contract"]["read_only_contract_references"]["contracts"]
        mut_schema["x-aos-contract"]["read_only_contract_references"]["contracts"] = [
            item
            for item in contracts
            if item.get("contract_id") != "ARKHE-EXTERNAL-RUNTIME-SUBORDINATION-CONTRACT-v0.1"
        ]

    def _ro_asfc_schema_id_drift(mut_schema: dict[str, Any]) -> None:
        for item in mut_schema["x-aos-contract"]["read_only_contract_references"]["contracts"]:
            if item.get("short_id") == "ASFC-v0.1":
                item["schema_id"] = "https://arkhe.computer/schemas/aos/v99/FORGED-ASFC.schema.json"

    def _ro_gate_g0_mutation_true(mut_schema: dict[str, Any]) -> None:
        mut_schema["x-aos-contract"]["read_only_contract_references"][
            "gate_g0_mutation_allowed"
        ] = True

    def _ro_missing_file(mut_schema: dict[str, Any]) -> None:
        for item in mut_schema["x-aos-contract"]["read_only_contract_references"]["contracts"]:
            if item.get("short_id") == "ERSC-v0.1":
                item["schema_path"] = "docs/contracts/NONEXISTENT-ERSC-v0.1.schema.json"

    def _ro_version_drift(mut_schema: dict[str, Any]) -> None:
        for item in mut_schema["x-aos-contract"]["read_only_contract_references"]["contracts"]:
            if item.get("short_id") == "ERSC-v0.1":
                item["version"] = "9.9.9"

    for ro_case_id, ro_mutator in (
        ("negative_read_only_refs_missing_ersc", _ro_remove_ersc),
        ("negative_read_only_refs_asfc_schema_id_drift", _ro_asfc_schema_id_drift),
        ("negative_read_only_refs_gate_g0_mutation_true", _ro_gate_g0_mutation_true),
        ("negative_read_only_refs_missing_file", _ro_missing_file),
        ("negative_read_only_refs_version_drift", _ro_version_drift),
    ):
        mut_schema = copy.deepcopy(schema)
        ro_mutator(mut_schema)
        ro_violations = validate_read_only_contract_references(mut_schema, repo_root=effective_root)
        ro_observed = sorted({v.code for v in ro_violations})
        ro_ok = CODE_READ_ONLY_CONTRACT_REF_INVALID in ro_observed
        if ro_ok:
            cases_passed += 1
        else:
            cases_failed += 1
            violations.append(
                Violation(
                    CODE_READ_ONLY_CONTRACT_REF_INVALID,
                    f"falha na mutação negativa de read_only_contract_references {ro_case_id!r}: "
                    f"esperado {CODE_READ_ONLY_CONTRACT_REF_INVALID!r}, obtido {ro_observed}",
                )
            )
        case_records.append(
            {
                "case_id": ro_case_id,
                "expected_code": CODE_READ_ONLY_CONTRACT_REF_INVALID,
                "expected_pass": False,
                "observed_codes": ro_observed,
                "passed": ro_ok,
            }
        )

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


def _map_agi_go_f0_ssot_violation_code(ssot_code: str) -> str:
    """Mapeia código de violação do SSOT `verify_agi_go_f0_readiness` para o namespace `AGI_GO_F0_*`."""
    mapped = AGI_GO_F0_SSOT_VIOLATION_CODE_MAP.get(ssot_code)
    if mapped is not None:
        return mapped
    if ssot_code.startswith("AGI_GO_F0_"):
        return ssot_code
    return f"AGI_GO_F0_{ssot_code}"


def adapt_agi_go_f0_readiness_report(
    ssot_report: agi_go_f0_ssot.ReadinessReport,
) -> VerificationReport:
    """Adapta `verify_agi_go_f0_readiness.ReadinessReport` para `VerificationReport` (`mode='agi_go_f0'`)."""
    checks_by_name = {check.name: check for check in ssot_report.checks}
    schema_check = checks_by_name.get("closed_schema_inventory")
    lock_check = checks_by_name.get("epistemic_lock_and_zero_go")

    schema_details = schema_check.details if schema_check is not None else {}
    lock_details = lock_check.details if lock_check is not None else {}

    artifact_sha256: dict[str, str] = dict(
        sorted((ssot_report.required_artifacts_sha256 or {}).items())
    )
    matrix_rel_str = AGI_GO_MATRIX_REL.as_posix()
    matrix_path = Path(ssot_report.repo_root) / AGI_GO_MATRIX_REL
    matrix_sha256 = artifact_sha256.get(matrix_rel_str, "")

    schema_digests: dict[str, str] = {
        record["path"]: record["sha256"]
        for record in ssot_report.schemas
        if isinstance(record, dict)
        and isinstance(record.get("path"), str)
        and isinstance(record.get("sha256"), str)
    }

    blockers_summary: dict[str, dict[str, Any]] = {}
    for record in ssot_report.blockers:
        if not isinstance(record, dict):
            continue
        bid = record.get("id")
        if not isinstance(bid, str) or not bid:
            continue
        raw_req_artifacts = record.get("required_artifacts")
        blocker_artifacts: dict[str, str] = {}
        if isinstance(raw_req_artifacts, list):
            for entry in raw_req_artifacts:
                if (
                    isinstance(entry, dict)
                    and isinstance(entry.get("path"), str)
                    and isinstance(entry.get("sha256"), str)
                ):
                    blocker_artifacts[entry["path"]] = entry["sha256"]
        phase_gate = record.get("phase_gate")
        status = record.get("status")
        blockers_summary[bid] = {
            "artifact_count": len(blocker_artifacts),
            "artifacts": dict(sorted(blocker_artifacts.items())),
            "phase_gate": phase_gate if isinstance(phase_gate, str) else "",
            "status": status if isinstance(status, str) else "",
        }

    raw_go_files = lock_details.get("go_files_found")
    go_files: list[str] = (
        [item for item in raw_go_files if isinstance(item, str)]
        if isinstance(raw_go_files, list)
        else []
    )
    raw_go_count = lock_details.get("go_files_count")
    go_files_count = raw_go_count if isinstance(raw_go_count, int) else len(go_files)
    go_runtime_files_permitted: bool | None = (
        False if (lock_check is not None and lock_check.passed) else None
    )

    raw_schemas_count = schema_details.get("discovered_count")
    schemas_count = raw_schemas_count if isinstance(raw_schemas_count, int) else len(schema_digests)
    raw_schemas_expected = schema_details.get("expected_count")
    schemas_expected = (
        raw_schemas_expected if isinstance(raw_schemas_expected, int) else len(AGI_GO_F0_SCHEMAS)
    )

    mapped_violations: list[Violation] = [
        Violation(
            _map_agi_go_f0_ssot_violation_code(item.code),
            item.message,
        )
        for item in ssot_report.violations
    ]
    if not ssot_report.passed and not mapped_violations:
        mapped_violations.append(
            Violation(
                "AGI_GO_F0_SSOT_REJECTED",
                "verificador SSOT verify_agi_go_f0_readiness rejeitou em modo fail-closed "
                f"(status={ssot_report.status!r})",
            )
        )

    sorted_violations = _dedupe_and_sort_violations(mapped_violations)
    passed = bool(ssot_report.passed) and len(sorted_violations) == 0
    ssot_payload = ssot_report.to_dict()

    return VerificationReport(
        mode="agi_go_f0",
        passed=passed,
        status="VERIFIED_AGI_GO_F0" if passed else "REJECTED_FAIL_CLOSED",
        schema_path=matrix_path.as_posix(),
        schema_sha256=matrix_sha256,
        violations=sorted_violations,
        agi_go_f0_summary={
            "artifact_sha256": artifact_sha256,
            "blockers": dict(sorted(blockers_summary.items())),
            "go_files": go_files,
            "go_files_count": go_files_count,
            "go_runtime_files_permitted": go_runtime_files_permitted,
            "matrix_path": matrix_rel_str,
            "matrix_sha256": matrix_sha256,
            "schema_sha256": dict(sorted(schema_digests.items())),
            "schemas_count": schemas_count,
            "schemas_expected": schemas_expected,
            "ssot_contract_id": agi_go_f0_ssot.CONTRACT_ID,
            "ssot_report_digest": ssot_payload["report_digest"],
            "ssot_status": ssot_report.status,
        },
    )


def verify_agi_go_f0(repo_root: Path) -> VerificationReport:
    """Delega integralmente a verificação F0 do AGI-GO ao verificador SSOT `verify_agi_go_f0_readiness`."""
    resolved_root = repo_root.resolve()
    if not resolved_root.is_dir():
        raise HomologationVerifierError(
            "AGI_GO_F0_REPO_ROOT_INVALID",
            f"raiz de repositório ausente ou inválida: {repo_root.as_posix()}",
        )

    ssot_report = agi_go_f0_ssot.verify_f0_readiness(resolved_root)
    return adapt_agi_go_f0_readiness_report(ssot_report)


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
            report = verify_report_file(args.report, schema_path, repo_root=args.repo_root)
        else:
            report = verify_schema_file(schema_path, repo_root=args.repo_root)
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
