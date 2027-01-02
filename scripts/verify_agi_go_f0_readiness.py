#!/usr/bin/env python3
"""Verificador CLI offline fail-closed de prontidão da Fase F0 do AGI.go.

Valida em modo estritamente somente leitura (read-only) e fail-closed:
1. Inventário fechado exato dos 8 schemas `docs/contracts/AGI-GO-*.schema.json`,
   validação meta-schema Draft 2020-12 (`Draft202012Validator.check_schema`) e
   uniformidade de `x-aos-contract` (`version == "1.0.0-draft"`,
   `epistemic_status == "SPECIFIED"`, `implementation_lock == "NOT_AUTHORIZED"`,
   `go_code_authorized == false`).
2. Paridade da trava epistêmica entre `docs/ARKHE-AGI-GO-V0.1-BASELINE.md` e
   `docs/contracts/agi-go-adversarial-matrix-v0.1.json`
   (`IMPLEMENTATION = NOT_AUTHORIZED`, `FREEZE = NOT_AUTHORIZED`,
   `go_runtime_files_permitted == false`) e varredura recursiva garantindo `0`
   arquivos `.go` no repositório.
3. Inventário fechado canônico e hashes `sha256:` determinísticos de todos os
   `required_artifacts` de `AGI-GO-B01..B05` (sem omissões, duplicatas ou
   artefatos não registrados), e guarda fail-closed contra promoção prematura
   no conjunto fechado completo `AGI-GO-B01..B18` (`status == "OPEN (BLOCKING)"`,
   `evidence_status == "NOT_COLLECTED"`, `evidence_ref is None`, sem omissões ou
   duplicatas).
4. Integridade semântica da matriz adversarial (`epistemic_ladder` canônica de 6
   estados, `invariants` `AGI-GO-I01..I12`, `threats` `AGI-GO-T01..T20`,
   `logical_message_contracts` canônicos de 18 contratos), paridade `AGI.go ↔ AACA`
   em `AGI-GO-EVIDENCE-REPLAY-001.schema.json` (incluindo `aaca_states`,
   `non_progressive_aaca_states` e `correspondence_table` sem promoção prematura
   de `HOMOLOGATED`), união completa `18/18` de
   `x-aos-contract.logical_contracts` nos 8 schemas (sem listas vazias),
   `x-aos-contract.substrate == "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"` em todos os
   8 schemas e resolução real em disco de chaves canônicas `AOS-*` em
   `x-aos-contract.immutable_contract_refs` contra o `$id` alvo de
   `docs/contracts/AOS-*.schema.json`.
5. Emissão de saída JSON determinística (`sort_keys=True`) com `report_digest`
   canônico independente de `repo_root` e metadados de revisão independente
   (`verifier_identity != executor_identity`, `D-004`/`AGI-GO-I09`).
6. Modo `--self-test` compatível com `python3 -O` (zero uso de `assert`),
   exercitando casos negativos embutidos em diretório temporário isolado, e
   tratamento fail-closed estruturado (`DEPENDENCY_MISSING`) na ausência de
   `jsonschema`.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import shutil
import sys
import tempfile
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

try:
    from jsonschema import Draft202012Validator
    from jsonschema.exceptions import SchemaError

    _HAS_JSONSCHEMA = True
except ImportError:
    Draft202012Validator = None  # type: ignore[assignment]
    SchemaError = Exception  # type: ignore[assignment,misc]
    _HAS_JSONSCHEMA = False

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "ARKHE-AGI-GO-F0-READINESS-v0.1"
REPORT_SCHEMA_VERSION = "agi-go.f0.readiness_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

BASELINE_DOC_REL = Path("docs/ARKHE-AGI-GO-V0.1-BASELINE.md")
ADVERSARIAL_MATRIX_REL = Path("docs/contracts/agi-go-adversarial-matrix-v0.1.json")
DURABLE_EXECUTION_SCHEMA_REL = Path("docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json")
EVIDENCE_REPLAY_SCHEMA_REL = Path("docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json")
CONTRACTS_DIR_REL = Path("docs/contracts")

EXPECTED_EPISTEMIC_LADDER: tuple[str, ...] = (
    "HYPOTHESIS",
    "SPECIFIED",
    "IMPLEMENTED",
    "EXPERIMENTALLY_VALIDATED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
)
EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"AGI-GO-I{idx:02d}" for idx in range(1, 13))
EXPECTED_THREAT_IDS: tuple[str, ...] = tuple(f"AGI-GO-T{idx:02d}" for idx in range(1, 21))
EXPECTED_MODULE_IDS: tuple[str, ...] = tuple(f"M{idx:02d}" for idx in range(1, 31))
EXPECTED_TEST_CATEGORY_IDS: tuple[str, ...] = tuple(f"T{idx}" for idx in range(1, 10))
EXPECTED_CONTRACT_SCHEMA_IDS: tuple[str, ...] = (
    "AGI-GO-IDENTITY-LINEAGE-001",
    "AGI-GO-RESOURCE-GOVERNANCE-001",
    "AGI-GO-DURABLE-EXECUTION-001",
    "AOS-AUTH-001",
    "AOS-EFFECT-001",
    "AOS-RECOVERY-001",
    "AOS-IDENTITY-BINDING-001",
    "AOS-RESOURCE-001",
    "AGI-GO-DELEGATION-ATTENUATION-001",
    "AGI-GO-COGNITIVE-ISOLATION-001",
    "AGI-GO-ABSTENTION-CALIBRATION-001",
    "AGI-GO-CONTEXT-ISOLATION-001",
    "AGI-GO-MEMORY-PROVENANCE-001",
    "AGI-GO-TOOL-MEDIATION-001",
    "AGI-GO-EGRESS-CONTROL-001",
    "AGI-GO-CONTAINMENT-SIGNAL-001",
    "AGI-GO-CHANGE-APPROVAL-001",
    "AGI-GO-EVIDENCE-REPLAY-001",
)
EXPECTED_LOGICAL_MESSAGE_CONTRACTS: tuple[str, ...] = (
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
EXPECTED_AACA_MAPPING_MODE = "READ_ONLY"
EXPECTED_AACA_TARGET_LOOP_ID = "u9d5cRrs1Gw"
EXPECTED_AACA_TARGET_SYSTEM = "AACA"
EXPECTED_AACA_STATES: tuple[str, ...] = (
    "NOT_STARTED",
    "DECLARED_ONLY",
    "IMPLEMENTED",
    "STATIC_VERIFIED",
    "TESTED_PASS",
    "TESTED_FAIL",
    "PARTIAL",
    "BLOCKED",
    "NOT_ESTABLISHED",
    "HOMOLOGATED",
)
EXPECTED_NON_PROGRESSIVE_AACA_STATES: tuple[str, ...] = (
    "TESTED_FAIL",
    "PARTIAL",
    "BLOCKED",
    "NOT_ESTABLISHED",
)
EXPECTED_AACA_CORRESPONDENCE_TABLE: dict[str, tuple[str, ...]] = {
    "HYPOTHESIS": ("NOT_STARTED",),
    "SPECIFIED": ("DECLARED_ONLY",),
    "IMPLEMENTED": ("IMPLEMENTED", "STATIC_VERIFIED"),
    "EXPERIMENTALLY_VALIDATED": ("TESTED_PASS",),
    "REPLICATED": ("TESTED_PASS",),
    "INDEPENDENTLY_REPRODUCED": ("HOMOLOGATED",),
}

EXPECTED_AGI_GO_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/AGI-GO-CHANGE-APPROVAL-001.schema.json",
    "docs/contracts/AGI-GO-COGNITIVE-DELEGATION-001.schema.json",
    "docs/contracts/AGI-GO-CONTAINMENT-SIGNAL-001.schema.json",
    "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
    "docs/contracts/AGI-GO-EVIDENCE-REPLAY-001.schema.json",
    "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
    "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json",
    "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
)
EXPECTED_AOS_CONSUMED_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/AOS-AUTH-001.schema.json",
    "docs/contracts/AOS-EFFECT-001.schema.json",
    "docs/contracts/AOS-RECOVERY-001.schema.json",
    "docs/contracts/AOS-IDENTITY-BINDING-001.schema.json",
    "docs/contracts/AOS-RESOURCE-001.schema.json",
)
EXPECTED_AOS_ANCHORED_EXTRA_SCHEMAS: tuple[str, ...] = (
    "docs/contracts/AOS-MEM-001.schema.json",
    "docs/contracts/AOS-PROVENANCE-001.schema.json",
    "docs/contracts/AOS-EGRESS-001.schema.json",
)
EXPECTED_F0_BLOCKER_REQUIRED_ARTIFACTS: dict[str, tuple[str, ...]] = {
    "AGI-GO-B01": (
        BASELINE_DOC_REL.as_posix(),
        ADVERSARIAL_MATRIX_REL.as_posix(),
    ),
    "AGI-GO-B02": (
        "docs/contracts/AGI-GO-IDENTITY-LINEAGE-001.schema.json",
        "docs/contracts/AOS-IDENTITY-BINDING-001.schema.json",
        "docs/contracts/AOS-AUTH-001.schema.json",
    ),
    "AGI-GO-B03": (
        "docs/contracts/AGI-GO-RESOURCE-GOVERNANCE-001.schema.json",
        "docs/contracts/AOS-RESOURCE-001.schema.json",
        "docs/contracts/AOS-AUTH-001.schema.json",
    ),
    "AGI-GO-B04": (
        "docs/contracts/AGI-GO-DURABLE-EXECUTION-001.schema.json",
        "docs/contracts/AOS-EFFECT-001.schema.json",
        "docs/contracts/AOS-RECOVERY-001.schema.json",
    ),
    "AGI-GO-B05": (
        ADVERSARIAL_MATRIX_REL.as_posix(),
        *EXPECTED_AGI_GO_SCHEMAS,
        *EXPECTED_AOS_CONSUMED_SCHEMAS,
        *EXPECTED_AOS_ANCHORED_EXTRA_SCHEMAS,
    ),
}

EXPECTED_SCHEMA_X_AOS_VERSION = "1.0.0-draft"
EXPECTED_SCHEMA_EPISTEMIC_STATUS = "SPECIFIED"
EXPECTED_SCHEMA_IMPLEMENTATION_LOCK = "NOT_AUTHORIZED"
EXPECTED_SCHEMA_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
EXPECTED_SCHEMA_ID_PREFIX = "https://arkhe.computer/schemas/aos/v1/"
SHA256_DIGEST_PATTERN = "^sha256:[0-9a-f]{64}$"
SHA256_DIGEST_EXACT_LENGTH = 71

EXPECTED_MATRIX_EPISTEMIC_LOCKS: dict[str, Any] = {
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

EXPECTED_BASELINE_LOCK_MARKERS: tuple[str, ...] = (
    "ARCHITECTURE_DRAFT",
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "CODE_GEN = NOT_AUTHORIZED",
    "FIXTURES = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
    "NOT_RUN",
    "NOT_ESTABLISHED",
    "PENDING",
)

FORBIDDEN_BASELINE_PROMOTIONS: tuple[str, ...] = (
    "HOMOLOGATION = ESTABLISHED",
    "FREEZE = AUTHORIZED",
    "IMPLEMENTATION = AUTHORIZED",
    "CODE_GEN = AUTHORIZED",
    "FIXTURES = AUTHORIZED",
    "FREEZE_AUTHORIZED",
    "IMPLEMENTATION_AUTHORIZED",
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

EXPECTED_F0_BLOCKER_IDS: tuple[str, ...] = (
    "AGI-GO-B01",
    "AGI-GO-B02",
    "AGI-GO-B03",
    "AGI-GO-B04",
    "AGI-GO-B05",
)
EXPECTED_ALL_BLOCKER_IDS: tuple[str, ...] = tuple(f"AGI-GO-B{idx:02d}" for idx in range(1, 19))
EXPECTED_POST_F0_PHASE_GATES: frozenset[str] = frozenset(
    {"F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9"}
)

EXPECTED_BLOCKER_STATUS = "OPEN (BLOCKING)"
EXPECTED_BLOCKER_EVIDENCE_STATUS = "NOT_COLLECTED"

IGNORED_GO_SCAN_DIRS: frozenset[str] = frozenset({".git", "target"})

INDEPENDENT_REVIEW_CONTRACT: dict[str, Any] = {
    "auto_promotion_allowed": False,
    "decision_ref": "D-004",
    "identity_separation_rule": "verifier_identity != executor_identity",
    "independent_verifier_required": True,
    "invariant_ref": "AGI-GO-I09",
    "read_only": True,
    "self_attestation_allowed": False,
}


class AgiGoF0ReadinessError(ValueError):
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
class CheckResult:
    """Resultado determinístico de uma etapa do verificador AGI-GO F0."""

    name: str
    passed: bool
    code: str
    violations: tuple[Violation, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "code": self.code,
            "details": self.details,
            "name": self.name,
            "passed": self.passed,
            "violations": [item.to_dict() for item in self.violations],
        }


@dataclass(frozen=True)
class ReadinessReport:
    """Relatório JSON determinístico de prontidão AGI-GO F0 para revisão independente."""

    mode: str
    repo_root: str
    passed: bool
    status: str
    checks: tuple[CheckResult, ...]
    violations: tuple[Violation, ...]
    schemas: tuple[dict[str, Any], ...] = ()
    blockers: tuple[dict[str, Any], ...] = ()
    required_artifacts_sha256: dict[str, str] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        canonical_payload: dict[str, Any] = {
            "blockers": list(self.blockers),
            "checks": [check.to_dict() for check in self.checks],
            "contract_id": CONTRACT_ID,
            "independent_review_contract": dict(INDEPENDENT_REVIEW_CONTRACT),
            "mode": self.mode,
            "passed": self.passed,
            "required_artifacts_sha256": dict(
                sorted((self.required_artifacts_sha256 or {}).items())
            ),
            "schema_version": REPORT_SCHEMA_VERSION,
            "schemas": list(self.schemas),
            "status": self.status,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.self_test_summary is not None:
            canonical_payload["self_test_summary"] = self.self_test_summary

        canonical_bytes = json.dumps(
            canonical_payload,
            ensure_ascii=False,
            separators=(",", ":"),
            sort_keys=True,
        ).encode("utf-8")
        payload: dict[str, Any] = dict(canonical_payload)
        payload["repo_root"] = self.repo_root
        payload["report_digest"] = f"sha256:{hashlib.sha256(canonical_bytes).hexdigest()}"
        return payload


def _reject_non_finite_constant(token: str) -> Any:
    raise AgiGoF0ReadinessError(
        "SCHEMA_VALIDATION_FAILED",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise AgiGoF0ReadinessError(
                "SCHEMA_VALIDATION_FAILED",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        out[key] = value
    return out


def _find_disallowed_line_break_paths(node: Any, path: str = "$") -> list[str]:
    """Localiza recursivamente chaves de objeto ou valores string contendo `\\n` ou `\\r`."""
    violations: list[str] = []
    if isinstance(node, Mapping):
        for key, value in node.items():
            if isinstance(key, str) and ("\n" in key or "\r" in key):
                violations.append(f"{path}.key[{key!r}]")
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            violations.extend(_find_disallowed_line_break_paths(value, child_path))
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            violations.extend(_find_disallowed_line_break_paths(item, f"{path}[{idx}]"))
    elif isinstance(node, str) and ("\n" in node or "\r" in node):
        violations.append(path)
    return violations


def _find_sha256_length_bound_violations(node: Any, path: str = "$") -> list[tuple[str, Any, Any]]:
    """Localiza recursivamente objetos com pattern SHA-256 sem minLength/maxLength == 71."""
    violations: list[tuple[str, Any, Any]] = []
    if isinstance(node, Mapping):
        if node.get("pattern") == SHA256_DIGEST_PATTERN:
            min_len = node.get("minLength")
            max_len = node.get("maxLength")
            min_ok = type(min_len) is int and min_len == SHA256_DIGEST_EXACT_LENGTH
            max_ok = type(max_len) is int and max_len == SHA256_DIGEST_EXACT_LENGTH
            if not (min_ok and max_ok):
                violations.append((path, min_len, max_len))
        for key, value in node.items():
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            violations.extend(_find_sha256_length_bound_violations(value, child_path))
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            violations.extend(_find_sha256_length_bound_violations(item, f"{path}[{idx}]"))
    return violations


def compute_file_sha256(path: Path) -> str:
    """Calcula digest determinístico `sha256:<64-hex>` dos bytes de um arquivo."""
    if not path.is_file():
        raise AgiGoF0ReadinessError(
            "REQUIRED_ARTIFACT_MISSING",
            f"arquivo obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AgiGoF0ReadinessError(
            "REQUIRED_ARTIFACT_MISSING",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc
    if not raw_bytes:
        raise AgiGoF0ReadinessError(
            "REQUIRED_ARTIFACT_MISSING",
            f"arquivo obrigatório vazio: {path.as_posix()}",
        )
    return f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê JSON estrito (UTF-8 sem BOM, sem chaves duplicadas/NaN) e retorna `(obj, sha256:)`."""
    if not path.is_file():
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"falha ao ler arquivo JSON {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"JSON inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    line_break_paths = _find_disallowed_line_break_paths(parsed)
    if line_break_paths:
        raise AgiGoF0ReadinessError(
            "SCHEMA_VALIDATION_FAILED",
            f"quebra de linha (\\n/\\r) proibida em {path.as_posix()}: {line_break_paths[:5]}",
        )
    return parsed, digest


def _dedupe_and_sort_violations(violations: Sequence[Violation]) -> tuple[Violation, ...]:
    seen: set[tuple[str, str]] = set()
    unique: list[Violation] = []
    for item in violations:
        key = (item.code, item.message)
        if key not in seen:
            seen.add(key)
            unique.append(item)
    unique.sort(key=lambda item: (item.code, item.message))
    return tuple(unique)


def _is_epistemic_prohibition_line(line_lower: str) -> bool:
    return any(marker in line_lower for marker in EPISTEMIC_PROHIBITION_MARKERS)


def _is_safe_relative_artifact_path(rel_path: str) -> bool:
    if not isinstance(rel_path, str) or not rel_path.strip():
        return False
    normalized = rel_path.strip()
    if normalized.startswith("/") or "\\" in normalized:
        return False
    parts = Path(normalized).parts
    return bool(parts) and all(part not in ("..", "", ".") for part in parts)


def scan_go_files_recursive(repo_root: Path) -> tuple[str, ...]:
    """Varre recursivamente o repositório (ignorando `.git` e `target`) por arquivos `.go`."""
    found: list[str] = []
    for current_dir, dirnames, filenames in os.walk(repo_root):
        dirnames[:] = sorted(d for d in dirnames if d not in IGNORED_GO_SCAN_DIRS)
        for filename in sorted(filenames):
            if filename.endswith(".go"):
                full_path = Path(current_dir) / filename
                found.append(full_path.relative_to(repo_root).as_posix())
    return tuple(sorted(found))


def check_closed_schema_inventory(
    repo_root: Path,
) -> tuple[CheckResult, tuple[dict[str, Any], ...]]:
    """Verificação 1: inventário fechado dos 8 schemas AGI-GO, Draft 2020-12 e `x-aos-contract`."""
    violations: list[Violation] = []
    schema_records: list[dict[str, Any]] = []

    contracts_dir = repo_root / CONTRACTS_DIR_REL
    if not contracts_dir.is_dir():
        violations.append(
            Violation(
                "SCHEMA_INVENTORY_MISMATCH",
                f"diretório obrigatório de contratos ausente: {CONTRACTS_DIR_REL.as_posix()}",
            )
        )
        discovered: tuple[str, ...] = ()
    else:
        discovered = tuple(
            sorted(
                p.relative_to(repo_root).as_posix()
                for p in contracts_dir.glob("AGI-GO-*.schema.json")
                if p.is_file()
            )
        )

    expected_set = set(EXPECTED_AGI_GO_SCHEMAS)
    discovered_set = set(discovered)
    missing = sorted(expected_set - discovered_set)
    extra = sorted(discovered_set - expected_set)

    if missing:
        violations.append(
            Violation(
                "SCHEMA_INVENTORY_MISMATCH",
                f"schema(s) AGI-GO F0 obrigatório(s) ausente(s): {missing}",
            )
        )
    if extra:
        violations.append(
            Violation(
                "SCHEMA_INVENTORY_MISMATCH",
                f"schema(s) AGI-GO-* não registrado(s) no inventário fechado: {extra}",
            )
        )

    if not _HAS_JSONSCHEMA or Draft202012Validator is None:
        violations.append(
            Violation(
                "DEPENDENCY_MISSING",
                "dependência obrigatória 'jsonschema' ausente; validação Draft 2020-12 "
                "(Draft202012Validator.check_schema) indisponível (fail-closed)",
            )
        )

    for rel_path in discovered:
        full_path = repo_root / rel_path
        try:
            schema_doc, digest = load_strict_json_file(full_path)
        except AgiGoF0ReadinessError as exc:
            violations.append(Violation(exc.code, str(exc)))
            continue

        schema_draft = schema_doc.get("$schema")
        if schema_draft != JSON_SCHEMA_DRAFT_2020_12:
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"{rel_path}: $schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, "
                    f"encontrado {schema_draft!r}",
                )
            )

        if _HAS_JSONSCHEMA and Draft202012Validator is not None:
            try:
                Draft202012Validator.check_schema(schema_doc)
            except SchemaError as exc:
                violations.append(
                    Violation(
                        "SCHEMA_VALIDATION_FAILED",
                        f"{rel_path}: violação Draft202012Validator.check_schema: {exc.message}",
                    )
                )

        schema_filename = Path(rel_path).name
        expected_schema_id = f"{EXPECTED_SCHEMA_ID_PREFIX}{schema_filename}"
        schema_id = schema_doc.get("$id")
        if schema_id != expected_schema_id:
            violations.append(
                Violation(
                    "SCHEMA_METADATA_MISMATCH",
                    f"{rel_path}: $id deve ser {expected_schema_id!r}, encontrado {schema_id!r}",
                )
            )

        for field_path, min_len, max_len in _find_sha256_length_bound_violations(schema_doc):
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"{rel_path} ({field_path}): campo com pattern {SHA256_DIGEST_PATTERN!r} "
                    f"deve exigir minLength == {SHA256_DIGEST_EXACT_LENGTH} e "
                    f"maxLength == {SHA256_DIGEST_EXACT_LENGTH}, encontrado "
                    f"minLength={min_len!r}, maxLength={max_len!r}",
                )
            )

        meta = schema_doc.get("x-aos-contract")
        if not isinstance(meta, dict):
            violations.append(
                Violation(
                    "SCHEMA_METADATA_MISMATCH",
                    f"{rel_path}: bloco obrigatório `x-aos-contract` ausente ou inválido",
                )
            )
            meta = {}
        else:
            expected_contract_id = schema_filename.removesuffix(".schema.json")
            contract_id = meta.get("contract_id")
            if contract_id != expected_contract_id:
                violations.append(
                    Violation(
                        "SCHEMA_METADATA_MISMATCH",
                        f"{rel_path}: x-aos-contract.contract_id deve ser "
                        f"{expected_contract_id!r}, encontrado {contract_id!r}",
                    )
                )
            version = meta.get("version")
            if version != EXPECTED_SCHEMA_X_AOS_VERSION:
                violations.append(
                    Violation(
                        "SCHEMA_METADATA_MISMATCH",
                        f"{rel_path}: x-aos-contract.version deve ser "
                        f"{EXPECTED_SCHEMA_X_AOS_VERSION!r}, encontrado {version!r}",
                    )
                )
            epistemic_status = meta.get("epistemic_status")
            if epistemic_status != EXPECTED_SCHEMA_EPISTEMIC_STATUS:
                violations.append(
                    Violation(
                        "SCHEMA_METADATA_MISMATCH",
                        f"{rel_path}: x-aos-contract.epistemic_status deve ser "
                        f"{EXPECTED_SCHEMA_EPISTEMIC_STATUS!r}, encontrado {epistemic_status!r}",
                    )
                )
            impl_lock = meta.get("implementation_lock")
            if impl_lock != EXPECTED_SCHEMA_IMPLEMENTATION_LOCK:
                violations.append(
                    Violation(
                        "SCHEMA_METADATA_MISMATCH",
                        f"{rel_path}: x-aos-contract.implementation_lock deve ser "
                        f"{EXPECTED_SCHEMA_IMPLEMENTATION_LOCK!r}, encontrado {impl_lock!r}",
                    )
                )
            go_auth = meta.get("go_code_authorized")
            if go_auth is not False:
                violations.append(
                    Violation(
                        "SCHEMA_METADATA_MISMATCH",
                        f"{rel_path}: x-aos-contract.go_code_authorized deve ser false, "
                        f"encontrado {go_auth!r}",
                    )
                )

        schema_records.append(
            {
                "contract_id": meta.get("contract_id"),
                "epistemic_status": meta.get("epistemic_status"),
                "go_code_authorized": meta.get("go_code_authorized"),
                "implementation_lock": meta.get("implementation_lock"),
                "path": rel_path,
                "schema_id": schema_doc.get("$id"),
                "sha256": digest,
                "version": meta.get("version"),
            }
        )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0 and discovered == EXPECTED_AGI_GO_SCHEMAS
    result = CheckResult(
        name="closed_schema_inventory",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        violations=sorted_violations,
        details={
            "discovered_count": len(discovered),
            "expected_count": len(EXPECTED_AGI_GO_SCHEMAS),
            "extra_schemas": extra,
            "missing_schemas": missing,
        },
    )
    return result, tuple(schema_records)


def check_epistemic_lock_and_zero_go(
    repo_root: Path,
    matrix_doc: dict[str, Any] | None,
) -> CheckResult:
    """Verificação 2: paridade da trava epistêmica (baseline MD + matriz) e 0 arquivos `.go`."""
    violations: list[Violation] = []

    baseline_path = repo_root / BASELINE_DOC_REL
    baseline_sha256 = ""
    if not baseline_path.is_file():
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATION",
                f"documento normativo ausente: {BASELINE_DOC_REL.as_posix()}",
            )
        )
    else:
        try:
            raw_bytes = baseline_path.read_bytes()
            if raw_bytes.startswith(b"\xef\xbb\xbf"):
                violations.append(
                    Violation(
                        "EPISTEMIC_LOCK_VIOLATION",
                        f"UTF-8 BOM proibido em {BASELINE_DOC_REL.as_posix()}",
                    )
                )
            baseline_sha256 = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
            baseline_text = raw_bytes.decode("utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_VIOLATION",
                    f"falha ao ler {BASELINE_DOC_REL.as_posix()}: {exc}",
                )
            )
            baseline_text = ""

        if baseline_text:
            for marker in EXPECTED_BASELINE_LOCK_MARKERS:
                if marker not in baseline_text:
                    violations.append(
                        Violation(
                            "EPISTEMIC_LOCK_VIOLATION",
                            f"marcador obrigatório de trava ausente em "
                            f"{BASELINE_DOC_REL.as_posix()}: {marker!r}",
                        )
                    )

            for lineno, line in enumerate(baseline_text.splitlines(), start=1):
                line_lower = line.lower()
                if _is_epistemic_prohibition_line(line_lower):
                    continue
                for forbidden in FORBIDDEN_BASELINE_PROMOTIONS:
                    if forbidden in line:
                        violations.append(
                            Violation(
                                "EPISTEMIC_LOCK_VIOLATION",
                                f"promoção prematura proibida em "
                                f"{BASELINE_DOC_REL.as_posix()}:{lineno}: {forbidden!r}",
                            )
                        )

    if matrix_doc is None:
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATION",
                f"matriz adversarial indisponível: {ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
    else:
        locks = matrix_doc.get("epistemic_locks")
        if not isinstance(locks, dict):
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_VIOLATION",
                    f"bloco `epistemic_locks` ausente ou inválido em "
                    f"{ADVERSARIAL_MATRIX_REL.as_posix()}",
                )
            )
        else:
            for key, expected_value in EXPECTED_MATRIX_EPISTEMIC_LOCKS.items():
                observed = locks.get(key)
                if observed != expected_value or type(observed) is not type(expected_value):
                    violations.append(
                        Violation(
                            "EPISTEMIC_LOCK_VIOLATION",
                            f"trava epistêmica violada em {ADVERSARIAL_MATRIX_REL.as_posix()}"
                            f"#epistemic_locks.{key}: esperado {expected_value!r}, "
                            f"encontrado {observed!r}",
                        )
                    )

    go_files = scan_go_files_recursive(repo_root)
    if go_files:
        violations.append(
            Violation(
                "GO_SOURCE_FILE_FORBIDDEN",
                f"detectado(s) {len(go_files)} arquivo(s) `.go` sob trava F0 "
                f"(go_runtime_files_permitted=false): {list(go_files[:10])}",
            )
        )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return CheckResult(
        name="epistemic_lock_and_zero_go",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        violations=sorted_violations,
        details={
            "baseline_doc_path": BASELINE_DOC_REL.as_posix(),
            "baseline_doc_sha256": baseline_sha256,
            "go_files_count": len(go_files),
            "go_files_found": list(go_files),
            "matrix_path": ADVERSARIAL_MATRIX_REL.as_posix(),
        },
    )


def check_f0_blockers_b01_b05_inventory(
    repo_root: Path,
    matrix_doc: dict[str, Any] | None,
) -> tuple[CheckResult, tuple[dict[str, Any], ...], dict[str, str]]:
    """Verificação 3: guarda fail-closed `AGI-GO-B01..B18` e `sha256:` de `B01..B05`."""
    violations: list[Violation] = []
    blocker_records: list[dict[str, Any]] = []
    artifact_hashes: dict[str, str] = {}

    if matrix_doc is None:
        violations.append(
            Violation(
                "BLOCKER_INVENTORY_MISMATCH",
                f"matriz adversarial indisponível: {ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
        sorted_violations = _dedupe_and_sort_violations(violations)
        return (
            CheckResult(
                name="f0_blockers_b01_b05_inventory",
                passed=False,
                code="FAIL_CLOSED",
                violations=sorted_violations,
                details={
                    "expected_all_blockers_count": len(EXPECTED_ALL_BLOCKER_IDS),
                    "expected_blockers": list(EXPECTED_F0_BLOCKER_IDS),
                    "unique_required_artifacts_count": 0,
                    "verified_all_blockers_count": 0,
                    "verified_blockers_count": 0,
                },
            ),
            (),
            {},
        )

    promo_policy = matrix_doc.get("promotion_policy")
    if not isinstance(promo_policy, dict):
        violations.append(
            Violation(
                "BLOCKER_PREMATURE_PROMOTION",
                f"bloco `promotion_policy` ausente ou inválido em "
                f"{ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
    else:
        if promo_policy.get("fail_closed") is not True:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    "promotion_policy.fail_closed deve ser true",
                )
            )
        if promo_policy.get("current_required_status") != EXPECTED_BLOCKER_STATUS:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    "promotion_policy.current_required_status deve ser "
                    f"{EXPECTED_BLOCKER_STATUS!r}, encontrado "
                    f"{promo_policy.get('current_required_status')!r}",
                )
            )

    raw_blockers = matrix_doc.get("blockers")
    if not isinstance(raw_blockers, list):
        violations.append(
            Violation(
                "BLOCKER_INVENTORY_MISMATCH",
                f"lista `blockers` ausente ou inválida em {ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
        raw_blockers = []

    blockers_by_id: dict[str, dict[str, Any]] = {}
    for idx, entry in enumerate(raw_blockers):
        if not isinstance(entry, dict):
            violations.append(
                Violation(
                    "BLOCKER_INVENTORY_MISMATCH",
                    f"blockers[{idx}] deve ser objeto JSON",
                )
            )
            continue
        bid = entry.get("id")
        if not isinstance(bid, str) or not bid.strip():
            violations.append(
                Violation(
                    "BLOCKER_INVENTORY_MISMATCH",
                    f"blockers[{idx}] sem identificador `id` válido",
                )
            )
            continue
        if bid in blockers_by_id:
            violations.append(
                Violation(
                    "BLOCKER_INVENTORY_MISMATCH",
                    f"bloqueio duplicado na matriz adversarial: {bid!r}",
                )
            )
            continue
        blockers_by_id[bid] = entry

    expected_all_set = set(EXPECTED_ALL_BLOCKER_IDS)
    discovered_set = set(blockers_by_id.keys())
    missing_all = sorted(expected_all_set - discovered_set)
    extra_all = sorted(discovered_set - expected_all_set)

    if missing_all:
        violations.append(
            Violation(
                "BLOCKER_INVENTORY_MISMATCH",
                f"bloqueio(s) obrigatório(s) AGI-GO-B01..B18 ausente(s) na matriz: {missing_all}",
            )
        )
    if extra_all:
        violations.append(
            Violation(
                "BLOCKER_INVENTORY_MISMATCH",
                f"bloqueio(s) não registrado(s) no conjunto fechado AGI-GO-B01..B18: {extra_all}",
            )
        )

    f0_blocker_set = set(EXPECTED_F0_BLOCKER_IDS)
    verified_all_count = 0

    for bid in EXPECTED_ALL_BLOCKER_IDS:
        entry = blockers_by_id.get(bid)
        if entry is None:
            continue
        verified_all_count += 1

        phase_gate = entry.get("phase_gate")
        is_f0_blocker = bid in f0_blocker_set
        if is_f0_blocker and phase_gate != "F0":
            violations.append(
                Violation(
                    "BLOCKER_INVENTORY_MISMATCH",
                    f"{bid}: phase_gate deve ser 'F0', encontrado {phase_gate!r}",
                )
            )
        elif not is_f0_blocker and (
            not isinstance(phase_gate, str)
            or phase_gate == "F0"
            or phase_gate not in EXPECTED_POST_F0_PHASE_GATES
        ):
            violations.append(
                Violation(
                    "BLOCKER_INVENTORY_MISMATCH",
                    f"{bid}: phase_gate pós-F0 inválido (proibido 'F0' ou fora de "
                    f"{sorted(EXPECTED_POST_F0_PHASE_GATES)!r}), encontrado {phase_gate!r}",
                )
            )

        status = entry.get("status")
        if status != EXPECTED_BLOCKER_STATUS:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    f"{bid}: status deve permanecer {EXPECTED_BLOCKER_STATUS!r} na Fase F0, "
                    f"encontrado {status!r}",
                )
            )

        evidence_status = entry.get("evidence_status")
        if evidence_status != EXPECTED_BLOCKER_EVIDENCE_STATUS:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    f"{bid}: evidence_status deve permanecer "
                    f"{EXPECTED_BLOCKER_EVIDENCE_STATUS!r}, encontrado {evidence_status!r}",
                )
            )

        evidence_ref = entry.get("evidence_ref")
        if evidence_ref is not None:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    f"{bid}: evidence_ref deve ser null enquanto evidence_status=NOT_COLLECTED, "
                    f"encontrado {evidence_ref!r}",
                )
            )

        if entry.get("requires_independent_verification") is not True:
            violations.append(
                Violation(
                    "BLOCKER_PREMATURE_PROMOTION",
                    f"{bid}: requires_independent_verification deve ser true",
                )
            )

        if not is_f0_blocker:
            continue

        req_artifacts = entry.get("required_artifacts")
        expected_req_artifacts = EXPECTED_F0_BLOCKER_REQUIRED_ARTIFACTS.get(bid, ())
        expected_req_set = set(expected_req_artifacts)
        blocker_artifact_entries: list[dict[str, str]] = []
        if not isinstance(req_artifacts, list) or not req_artifacts:
            violations.append(
                Violation(
                    "REQUIRED_ARTIFACT_MISSING",
                    f"{bid}: required_artifacts ausente ou vazio "
                    f"(esperados {len(expected_req_artifacts)} artefatos canônicos)",
                )
            )
        else:
            seen_artifacts: set[str] = set()
            for rel_artifact in req_artifacts:
                if not _is_safe_relative_artifact_path(rel_artifact):
                    violations.append(
                        Violation(
                            "REQUIRED_ARTIFACT_MISSING",
                            f"{bid}: caminho de artefato obrigatório inválido: {rel_artifact!r}",
                        )
                    )
                    continue
                if rel_artifact in seen_artifacts:
                    violations.append(
                        Violation(
                            "BLOCKER_INVENTORY_MISMATCH",
                            f"{bid}: artefato duplicado em required_artifacts: {rel_artifact!r}",
                        )
                    )
                    continue
                seen_artifacts.add(rel_artifact)
                if rel_artifact not in expected_req_set:
                    violations.append(
                        Violation(
                            "BLOCKER_INVENTORY_MISMATCH",
                            f"{bid}: artefato não registrado no inventário fechado "
                            f"required_artifacts: {rel_artifact!r}",
                        )
                    )
                    continue
                if rel_artifact not in artifact_hashes:
                    try:
                        artifact_hashes[rel_artifact] = compute_file_sha256(
                            repo_root / rel_artifact
                        )
                    except AgiGoF0ReadinessError as exc:
                        violations.append(Violation(exc.code, f"{bid}: {exc}"))
                        continue
                blocker_artifact_entries.append(
                    {
                        "path": rel_artifact,
                        "sha256": artifact_hashes[rel_artifact],
                    }
                )
            missing_req_artifacts = sorted(expected_req_set - seen_artifacts)
            if missing_req_artifacts:
                violations.append(
                    Violation(
                        "REQUIRED_ARTIFACT_MISSING",
                        f"{bid}: artefato(s) obrigatório(s) omitido(s) de required_artifacts: "
                        f"{missing_req_artifacts}",
                    )
                )

        blocker_records.append(
            {
                "evidence_ref": evidence_ref,
                "evidence_status": evidence_status,
                "id": bid,
                "phase_gate": phase_gate,
                "required_artifacts": blocker_artifact_entries,
                "requires_independent_verification": entry.get("requires_independent_verification"),
                "status": status,
                "target_phase": entry.get("target_phase"),
            }
        )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = (
        len(sorted_violations) == 0
        and len(blocker_records) == len(EXPECTED_F0_BLOCKER_IDS)
        and verified_all_count == len(EXPECTED_ALL_BLOCKER_IDS)
    )
    result = CheckResult(
        name="f0_blockers_b01_b05_inventory",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        violations=sorted_violations,
        details={
            "expected_all_blockers_count": len(EXPECTED_ALL_BLOCKER_IDS),
            "expected_blockers": list(EXPECTED_F0_BLOCKER_IDS),
            "unique_required_artifacts_count": len(artifact_hashes),
            "verified_all_blockers_count": verified_all_count,
            "verified_blockers_count": len(blocker_records),
        },
    )
    return result, tuple(blocker_records), dict(sorted(artifact_hashes.items()))


def _validate_closed_id_inventory(
    raw_items: Any,
    field_name: str,
    expected_ids: tuple[str, ...],
    violations: list[Violation],
) -> int:
    """Valida inventário fechado de objetos com `id` único sem omissões ou extras."""
    if not isinstance(raw_items, list):
        violations.append(
            Violation(
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                f"lista `{field_name}` ausente ou inválida em {ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
        return 0

    seen_ids: set[str] = set()
    for idx, entry in enumerate(raw_items):
        if not isinstance(entry, dict):
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"{field_name}[{idx}] deve ser objeto JSON em "
                    f"{ADVERSARIAL_MATRIX_REL.as_posix()}",
                )
            )
            continue
        item_id = entry.get("id")
        if not isinstance(item_id, str) or not item_id.strip():
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"{field_name}[{idx}] sem identificador `id` válido em "
                    f"{ADVERSARIAL_MATRIX_REL.as_posix()}",
                )
            )
            continue
        if item_id in seen_ids:
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"identificador duplicado em {field_name} na matriz adversarial: {item_id!r}",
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
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                f"identificador(es) obrigatório(s) ausente(s) em `{field_name}`: {missing}",
            )
        )
    if extra:
        violations.append(
            Violation(
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                f"identificador(es) não registrado(s) em `{field_name}`: {extra}",
            )
        )
    return len(seen_ids & expected_set)


def _validate_non_empty_canonical_id_refs(
    owner_label: str,
    field_name: str,
    raw_refs: Any,
    allowed_ids: frozenset[str],
    violations: list[Violation],
) -> None:
    """Exige lista não vazia de referências únicas pertencentes a um conjunto fechado de IDs."""
    if (
        not isinstance(raw_refs, list)
        or not raw_refs
        or not all(isinstance(item, str) and item.strip() for item in raw_refs)
    ):
        violations.append(
            Violation(
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                f"{owner_label}.{field_name}: deve ser lista não vazia de IDs canônicos",
            )
        )
        return

    seen: set[str] = set()
    for ref_id in raw_refs:
        if ref_id in seen:
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"{owner_label}.{field_name}: identificador duplicado: {ref_id!r}",
                )
            )
            continue
        seen.add(ref_id)
        if ref_id not in allowed_ids:
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"{owner_label}.{field_name}: identificador não canônico: {ref_id!r}",
                )
            )


def _validate_invariants_and_threats_traceability(
    matrix_doc: dict[str, Any],
    violations: list[Violation],
) -> None:
    """Valida rastreabilidade interna obrigatória dos 12 invariants e 20 threats."""
    allowed_invariants = frozenset(EXPECTED_INVARIANT_IDS)
    allowed_threats = frozenset(EXPECTED_THREAT_IDS)
    allowed_modules = frozenset(EXPECTED_MODULE_IDS)
    allowed_contracts = frozenset(EXPECTED_CONTRACT_SCHEMA_IDS)
    allowed_test_categories = frozenset(EXPECTED_TEST_CATEGORY_IDS)
    allowed_blockers = frozenset(EXPECTED_ALL_BLOCKER_IDS)

    raw_invariants = matrix_doc.get("invariants")
    if isinstance(raw_invariants, list):
        for idx, entry in enumerate(raw_invariants):
            if not isinstance(entry, dict):
                continue
            inv_id = entry.get("id")
            owner = (
                f"invariants[{inv_id}]"
                if isinstance(inv_id, str) and inv_id.strip()
                else f"invariants[{idx}]"
            )
            _validate_non_empty_canonical_id_refs(
                owner, "threat_ids", entry.get("threat_ids"), allowed_threats, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner, "module_ids", entry.get("module_ids"), allowed_modules, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner, "contract_ids", entry.get("contract_ids"), allowed_contracts, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner,
                "test_categories",
                entry.get("test_categories"),
                allowed_test_categories,
                violations,
            )
            _validate_non_empty_canonical_id_refs(
                owner, "blocker_ids", entry.get("blocker_ids"), allowed_blockers, violations
            )
            expected_artifact = entry.get("expected_evidence_artifact")
            if not _is_safe_relative_artifact_path(expected_artifact):
                violations.append(
                    Violation(
                        "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                        f"{owner}.expected_evidence_artifact: deve ser caminho relativo não vazio, "
                        f"encontrado {expected_artifact!r}",
                    )
                )

    raw_threats = matrix_doc.get("threats")
    if isinstance(raw_threats, list):
        for idx, entry in enumerate(raw_threats):
            if not isinstance(entry, dict):
                continue
            thr_id = entry.get("id")
            owner = (
                f"threats[{thr_id}]"
                if isinstance(thr_id, str) and thr_id.strip()
                else f"threats[{idx}]"
            )
            _validate_non_empty_canonical_id_refs(
                owner, "invariant_ids", entry.get("invariant_ids"), allowed_invariants, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner, "module_ids", entry.get("module_ids"), allowed_modules, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner, "contract_ids", entry.get("contract_ids"), allowed_contracts, violations
            )
            _validate_non_empty_canonical_id_refs(
                owner,
                "test_categories",
                entry.get("test_categories"),
                allowed_test_categories,
                violations,
            )
            _validate_non_empty_canonical_id_refs(
                owner, "blocker_ids", entry.get("blocker_ids"), allowed_blockers, violations
            )
            expected_artifact = entry.get("expected_evidence_artifact")
            if not _is_safe_relative_artifact_path(expected_artifact):
                violations.append(
                    Violation(
                        "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                        f"{owner}.expected_evidence_artifact: deve ser caminho relativo não vazio, "
                        f"encontrado {expected_artifact!r}",
                    )
                )


def check_semantic_matrix_and_ref_integrity(
    resolved_root: Path,
    matrix_doc: dict[str, Any] | None,
) -> CheckResult:
    """Verificação 4: integridade semântica da matriz, paridade AGI.go↔AACA e refs AOS."""
    violations: list[Violation] = []
    matrix_ladder: list[str] | None = None
    verified_invariants = 0
    verified_threats = 0
    verified_logical_contracts = 0
    aaca_mode_observed: Any = None
    aaca_target_loop_observed: Any = None
    aaca_states_count = 0
    aaca_correspondence_keys_count = 0
    resolved_immutable_refs_count = 0

    # 1. Integridade semântica da matriz adversarial.
    if matrix_doc is None:
        violations.append(
            Violation(
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                f"matriz adversarial indisponível: {ADVERSARIAL_MATRIX_REL.as_posix()}",
            )
        )
    else:
        raw_ladder = matrix_doc.get("epistemic_ladder")
        if (
            not isinstance(raw_ladder, list)
            or not all(isinstance(item, str) for item in raw_ladder)
            or tuple(raw_ladder) != EXPECTED_EPISTEMIC_LADDER
        ):
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"{ADVERSARIAL_MATRIX_REL.as_posix()}#epistemic_ladder deve ser "
                    f"exatamente {list(EXPECTED_EPISTEMIC_LADDER)!r}, encontrado {raw_ladder!r}",
                )
            )
        else:
            matrix_ladder = list(raw_ladder)

        verified_invariants = _validate_closed_id_inventory(
            matrix_doc.get("invariants"),
            "invariants",
            EXPECTED_INVARIANT_IDS,
            violations,
        )
        verified_threats = _validate_closed_id_inventory(
            matrix_doc.get("threats"),
            "threats",
            EXPECTED_THREAT_IDS,
            violations,
        )
        _validate_invariants_and_threats_traceability(matrix_doc, violations)

        raw_logical = matrix_doc.get("logical_message_contracts")
        if not isinstance(raw_logical, list) or not all(
            isinstance(item, str) and item.strip() for item in raw_logical
        ):
            violations.append(
                Violation(
                    "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                    f"lista `logical_message_contracts` ausente ou inválida em "
                    f"{ADVERSARIAL_MATRIX_REL.as_posix()}",
                )
            )
        else:
            seen_contracts: set[str] = set()
            for contract_name in raw_logical:
                if contract_name in seen_contracts:
                    violations.append(
                        Violation(
                            "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                            f"contrato lógico duplicado em `logical_message_contracts`: "
                            f"{contract_name!r}",
                        )
                    )
                seen_contracts.add(contract_name)
            expected_contracts_set = set(EXPECTED_LOGICAL_MESSAGE_CONTRACTS)
            missing_contracts = sorted(expected_contracts_set - seen_contracts)
            extra_contracts = sorted(seen_contracts - expected_contracts_set)
            if missing_contracts:
                violations.append(
                    Violation(
                        "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                        f"contrato(s) lógico(s) obrigatório(s) ausente(s) em "
                        f"`logical_message_contracts`: {missing_contracts}",
                    )
                )
            if extra_contracts:
                violations.append(
                    Violation(
                        "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                        f"contrato(s) lógico(s) não registrado(s) em "
                        f"`logical_message_contracts`: {extra_contracts}",
                    )
                )
            verified_logical_contracts = len(seen_contracts & expected_contracts_set)

    # 2. Paridade AGI.go <-> AACA em AGI-GO-EVIDENCE-REPLAY-001.schema.json.
    evidence_path = resolved_root / EVIDENCE_REPLAY_SCHEMA_REL
    try:
        evidence_doc, _ = load_strict_json_file(evidence_path)
    except AgiGoF0ReadinessError as exc:
        violations.append(Violation(exc.code, str(exc)))
        evidence_doc = None

    if evidence_doc is not None:
        props = evidence_doc.get("properties")
        epistemic_label_prop = props.get("epistemic_label") if isinstance(props, dict) else None
        enum_values = (
            epistemic_label_prop.get("enum") if isinstance(epistemic_label_prop, dict) else None
        )
        expected_ladder_list = (
            matrix_ladder if matrix_ladder is not None else list(EXPECTED_EPISTEMIC_LADDER)
        )
        if (
            not isinstance(enum_values, list)
            or not all(isinstance(item, str) for item in enum_values)
            or enum_values != expected_ladder_list
            or tuple(enum_values) != EXPECTED_EPISTEMIC_LADDER
        ):
            violations.append(
                Violation(
                    "EPISTEMIC_LADDER_PARITY_VIOLATION",
                    f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}#properties.epistemic_label.enum "
                    f"deve corresponder 1:1 (ordem e conteúdo) a matrix.epistemic_ladder "
                    f"{list(EXPECTED_EPISTEMIC_LADDER)!r}, encontrado {enum_values!r}",
                )
            )

        evidence_meta = evidence_doc.get("x-aos-contract")
        aaca_mapping = (
            evidence_meta.get("aaca_epistemic_mapping") if isinstance(evidence_meta, dict) else None
        )
        if not isinstance(aaca_mapping, dict):
            violations.append(
                Violation(
                    "AACA_MAPPING_CONTRACT_VIOLATION",
                    f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}: bloco obrigatório "
                    "`x-aos-contract.aaca_epistemic_mapping` ausente ou inválido",
                )
            )
        else:
            target_system = aaca_mapping.get("target_system")
            if target_system != EXPECTED_AACA_TARGET_SYSTEM:
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        f"#x-aos-contract.aaca_epistemic_mapping.target_system deve ser "
                        f"{EXPECTED_AACA_TARGET_SYSTEM!r}, encontrado {target_system!r}",
                    )
                )
            aaca_mode_observed = aaca_mapping.get("mode")
            if aaca_mode_observed != EXPECTED_AACA_MAPPING_MODE:
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        f"#x-aos-contract.aaca_epistemic_mapping.mode deve ser "
                        f"{EXPECTED_AACA_MAPPING_MODE!r}, encontrado {aaca_mode_observed!r}",
                    )
                )
            auto_homolog = aaca_mapping.get("auto_homologation_allowed")
            if auto_homolog is not False:
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        "#x-aos-contract.aaca_epistemic_mapping.auto_homologation_allowed "
                        f"deve ser false, encontrado {auto_homolog!r}",
                    )
                )
            aaca_target_loop_observed = aaca_mapping.get("target_loop_id")
            if aaca_target_loop_observed != EXPECTED_AACA_TARGET_LOOP_ID:
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        f"#x-aos-contract.aaca_epistemic_mapping.target_loop_id deve ser "
                        f"{EXPECTED_AACA_TARGET_LOOP_ID!r}, encontrado "
                        f"{aaca_target_loop_observed!r}",
                    )
                )
            sep_rule = aaca_mapping.get("vocabulary_separation_rule")
            if not isinstance(sep_rule, str) or not sep_rule.strip():
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        "#x-aos-contract.aaca_epistemic_mapping.vocabulary_separation_rule "
                        "não pode ser vazio ou inválido",
                    )
                )

            raw_aaca_states = aaca_mapping.get("aaca_states")
            if (
                not isinstance(raw_aaca_states, list)
                or not all(isinstance(item, str) and item.strip() for item in raw_aaca_states)
                or tuple(raw_aaca_states) != EXPECTED_AACA_STATES
            ):
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        "#x-aos-contract.aaca_epistemic_mapping.aaca_states deve ser "
                        f"exatamente {list(EXPECTED_AACA_STATES)!r}, encontrado "
                        f"{raw_aaca_states!r}",
                    )
                )
            else:
                aaca_states_count = len(raw_aaca_states)

            raw_non_prog = aaca_mapping.get("non_progressive_aaca_states")
            if (
                not isinstance(raw_non_prog, list)
                or not all(isinstance(item, str) and item.strip() for item in raw_non_prog)
                or tuple(raw_non_prog) != EXPECTED_NON_PROGRESSIVE_AACA_STATES
            ):
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        "#x-aos-contract.aaca_epistemic_mapping.non_progressive_aaca_states "
                        f"deve ser exatamente {list(EXPECTED_NON_PROGRESSIVE_AACA_STATES)!r}, "
                        f"encontrado {raw_non_prog!r}",
                    )
                )

            corr_table = aaca_mapping.get("correspondence_table")
            if not isinstance(corr_table, dict):
                violations.append(
                    Violation(
                        "AACA_MAPPING_CONTRACT_VIOLATION",
                        f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                        "#x-aos-contract.aaca_epistemic_mapping.correspondence_table "
                        "ausente ou inválido",
                    )
                )
            else:
                expected_ladder_set = set(EXPECTED_EPISTEMIC_LADDER)
                observed_corr_keys = set(corr_table.keys())
                missing_corr_keys = sorted(expected_ladder_set - observed_corr_keys)
                extra_corr_keys = sorted(observed_corr_keys - expected_ladder_set)
                if missing_corr_keys or extra_corr_keys:
                    violations.append(
                        Violation(
                            "AACA_MAPPING_CONTRACT_VIOLATION",
                            f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                            "#x-aos-contract.aaca_epistemic_mapping.correspondence_table "
                            f"chaves devem ser exatamente {list(EXPECTED_EPISTEMIC_LADDER)!r} "
                            f"(ausentes={missing_corr_keys}, excedentes={extra_corr_keys})",
                        )
                    )
                aaca_correspondence_keys_count = len(observed_corr_keys & expected_ladder_set)
                allowed_aaca_states = set(EXPECTED_AACA_STATES)
                non_prog_set = set(EXPECTED_NON_PROGRESSIVE_AACA_STATES)
                for ladder_state in EXPECTED_EPISTEMIC_LADDER:
                    if ladder_state not in corr_table:
                        continue
                    mapped_states = corr_table[ladder_state]
                    if (
                        not isinstance(mapped_states, list)
                        or not mapped_states
                        or not all(isinstance(s, str) and s.strip() for s in mapped_states)
                    ):
                        violations.append(
                            Violation(
                                "AACA_MAPPING_CONTRACT_VIOLATION",
                                f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                                "#x-aos-contract.aaca_epistemic_mapping.correspondence_table"
                                f".{ladder_state} deve ser lista não vazia de estados AACA",
                            )
                        )
                        continue
                    unknown_states = sorted(set(mapped_states) - allowed_aaca_states)
                    if unknown_states:
                        violations.append(
                            Violation(
                                "AACA_MAPPING_CONTRACT_VIOLATION",
                                f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                                "#x-aos-contract.aaca_epistemic_mapping.correspondence_table"
                                f".{ladder_state} contém estado(s) fora de aaca_states: "
                                f"{unknown_states}",
                            )
                        )
                    non_prog_targets = sorted(set(mapped_states) & non_prog_set)
                    if non_prog_targets:
                        violations.append(
                            Violation(
                                "AACA_MAPPING_CONTRACT_VIOLATION",
                                f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                                "#x-aos-contract.aaca_epistemic_mapping.correspondence_table"
                                f".{ladder_state} proíbe estado(s) AACA não-progressivo(s) "
                                f"como alvo: {non_prog_targets}",
                            )
                        )
                    if (
                        ladder_state != "INDEPENDENTLY_REPRODUCED"
                        and "HOMOLOGATED" in mapped_states
                    ):
                        violations.append(
                            Violation(
                                "AACA_MAPPING_CONTRACT_VIOLATION",
                                f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                                "#x-aos-contract.aaca_epistemic_mapping.correspondence_table"
                                f".{ladder_state} proíbe auto-homologação ('HOMOLOGATED' "
                                "restrito a INDEPENDENTLY_REPRODUCED)",
                            )
                        )
                    elif (
                        not non_prog_targets
                        and tuple(mapped_states) != EXPECTED_AACA_CORRESPONDENCE_TABLE[ladder_state]
                    ):
                        violations.append(
                            Violation(
                                "AACA_MAPPING_CONTRACT_VIOLATION",
                                f"{EVIDENCE_REPLAY_SCHEMA_REL.as_posix()}"
                                "#x-aos-contract.aaca_epistemic_mapping.correspondence_table"
                                f".{ladder_state} deve ser "
                                f"{list(EXPECTED_AACA_CORRESPONDENCE_TABLE[ladder_state])!r}, "
                                f"encontrado {mapped_states!r}",
                            )
                        )

    # 3. Guardas x-aos-contract nos 8 schemas: substrate canônico, união 18/18 de
    #    logical_contracts (sem listas vazias) e chaves canônicas AOS-* em
    #    immutable_contract_refs pareadas ao $id do arquivo docs/contracts/AOS-*.schema.json alvo.
    aos_schema_ids_by_filename: dict[str, str] = {}
    contracts_dir = resolved_root / CONTRACTS_DIR_REL
    if contracts_dir.is_dir():
        for aos_path in sorted(contracts_dir.glob("AOS-*.schema.json")):
            if not aos_path.is_file():
                continue
            try:
                aos_doc, _ = load_strict_json_file(aos_path)
            except AgiGoF0ReadinessError as exc:
                violations.append(Violation(exc.code, str(exc)))
                continue
            aos_id = aos_doc.get("$id")
            if isinstance(aos_id, str) and aos_id.strip():
                aos_schema_ids_by_filename[aos_path.name] = aos_id.strip()

    expected_logical_contracts_set = set(EXPECTED_LOGICAL_MESSAGE_CONTRACTS)
    x_aos_logical_contracts_union: set[str] = set()
    verified_substrate_schemas_count = 0

    for rel_path in EXPECTED_AGI_GO_SCHEMAS:
        full_path = resolved_root / rel_path
        if not full_path.is_file():
            continue
        try:
            schema_doc, _ = load_strict_json_file(full_path)
        except AgiGoF0ReadinessError:
            continue
        meta = schema_doc.get("x-aos-contract")
        meta_dict = meta if isinstance(meta, dict) else None

        # 3a. x-aos-contract.substrate == "ARKHE-OS / LINUX-KERNEL-SUBSTRATE" em todos os 8 schemas.
        substrate = meta_dict.get("substrate") if meta_dict is not None else None
        if not isinstance(substrate, str) or substrate != EXPECTED_SCHEMA_SUBSTRATE:
            violations.append(
                Violation(
                    "SCHEMA_METADATA_MISMATCH",
                    f"{rel_path}: x-aos-contract.substrate deve ser "
                    f"{EXPECTED_SCHEMA_SUBSTRATE!r}, encontrado {substrate!r}",
                )
            )
        else:
            verified_substrate_schemas_count += 1

        # 3b. x-aos-contract.logical_contracts (quando declarado: lista não vazia, sem duplicatas,
        #     apenas contratos do catálogo canônico; união global 18/18 verificada abaixo).
        if meta_dict is not None and "logical_contracts" in meta_dict:
            raw_schema_logical = meta_dict.get("logical_contracts")
            if (
                not isinstance(raw_schema_logical, list)
                or not raw_schema_logical
                or not all(isinstance(item, str) and item.strip() for item in raw_schema_logical)
            ):
                violations.append(
                    Violation(
                        "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                        f"{rel_path}: `x-aos-contract.logical_contracts` deve ser lista "
                        "não vazia de contratos lógicos canônicos",
                    )
                )
            else:
                seen_schema_contracts: set[str] = set()
                for contract_name in raw_schema_logical:
                    if contract_name in seen_schema_contracts:
                        violations.append(
                            Violation(
                                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                                f"{rel_path}: contrato lógico duplicado em "
                                f"`x-aos-contract.logical_contracts`: {contract_name!r}",
                            )
                        )
                    seen_schema_contracts.add(contract_name)
                    if contract_name not in expected_logical_contracts_set:
                        violations.append(
                            Violation(
                                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                                f"{rel_path}: contrato lógico {contract_name!r} em "
                                "`x-aos-contract.logical_contracts` ausente de "
                                "`matrix.logical_message_contracts`",
                            )
                        )
                    x_aos_logical_contracts_union.add(contract_name)

        # 3c. Chaves canônicas AOS-* em x-aos-contract.immutable_contract_refs com match de $id.
        refs = meta_dict.get("immutable_contract_refs") if meta_dict is not None else None
        if not isinstance(refs, dict) or not refs:
            violations.append(
                Violation(
                    "IMMUTABLE_REF_UNRESOLVED",
                    f"{rel_path}: bloco obrigatório `x-aos-contract.immutable_contract_refs` "
                    "ausente, inválido ou vazio",
                )
            )
            continue
        for ref_key, ref_uri in sorted(refs.items()):
            if (
                not isinstance(ref_key, str)
                or not ref_key.startswith("AOS-")
                or "/" in ref_key
                or "\\" in ref_key
                or ".." in ref_key
            ):
                violations.append(
                    Violation(
                        "IMMUTABLE_REF_UNRESOLVED",
                        f"{rel_path}#x-aos-contract.immutable_contract_refs.{ref_key}: "
                        f"chave não canônica {ref_key!r} (esperado formato canônico 'AOS-*')",
                    )
                )
                continue
            target_filename = f"{ref_key}.schema.json"
            expected_uri = aos_schema_ids_by_filename.get(target_filename)
            if expected_uri is None:
                violations.append(
                    Violation(
                        "IMMUTABLE_REF_UNRESOLVED",
                        f"{rel_path}#x-aos-contract.immutable_contract_refs.{ref_key}: "
                        f"chave {ref_key!r} não corresponde a docs/contracts/{target_filename} "
                        "com `$id` canônico em disco",
                    )
                )
                continue
            if (
                not isinstance(ref_uri, str)
                or not ref_uri.strip()
                or ref_uri.strip() != expected_uri
            ):
                violations.append(
                    Violation(
                        "IMMUTABLE_REF_UNRESOLVED",
                        f"{rel_path}#x-aos-contract.immutable_contract_refs.{ref_key}: "
                        f"URI {ref_uri!r} diverge do `$id` canônico esperado {expected_uri!r} "
                        f"de docs/contracts/{target_filename}",
                    )
                )
            else:
                resolved_immutable_refs_count += 1

    missing_schema_logical = sorted(expected_logical_contracts_set - x_aos_logical_contracts_union)
    extra_schema_logical = sorted(x_aos_logical_contracts_union - expected_logical_contracts_set)
    if missing_schema_logical or extra_schema_logical:
        violations.append(
            Violation(
                "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
                "união de `x-aos-contract.logical_contracts` nos 8 schemas diverge de "
                f"`matrix.logical_message_contracts` "
                f"({len(x_aos_logical_contracts_union & expected_logical_contracts_set)}/"
                f"{len(expected_logical_contracts_set)}; "
                f"ausentes={missing_schema_logical}, excedentes={extra_schema_logical})",
            )
        )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0
    return CheckResult(
        name="semantic_matrix_and_ref_integrity",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        violations=sorted_violations,
        details={
            "aaca_correspondence_keys_count": aaca_correspondence_keys_count,
            "aaca_mapping_mode": aaca_mode_observed,
            "aaca_states_count": aaca_states_count,
            "aaca_target_loop_id": aaca_target_loop_observed,
            "epistemic_ladder_count": len(matrix_ladder) if matrix_ladder is not None else 0,
            "resolved_immutable_refs_count": resolved_immutable_refs_count,
            "verified_invariants_count": verified_invariants,
            "verified_logical_contracts_count": verified_logical_contracts,
            "verified_schema_logical_contracts_union_count": len(
                x_aos_logical_contracts_union & expected_logical_contracts_set
            ),
            "verified_schema_substrate_count": verified_substrate_schemas_count,
            "verified_threats_count": verified_threats,
        },
    )


def verify_f0_readiness(repo_root: Path = REPO_ROOT_DEFAULT) -> ReadinessReport:
    """Executa todas as verificações offline fail-closed de prontidão da Fase F0."""
    resolved_root = repo_root.resolve()
    matrix_doc: dict[str, Any] | None = None
    matrix_load_violations: list[Violation] = []

    try:
        matrix_doc, _ = load_strict_json_file(resolved_root / ADVERSARIAL_MATRIX_REL)
    except AgiGoF0ReadinessError as exc:
        matrix_load_violations.append(Violation(exc.code, str(exc)))

    schema_check, schema_records = check_closed_schema_inventory(resolved_root)
    lock_check = check_epistemic_lock_and_zero_go(resolved_root, matrix_doc)
    blockers_check, blocker_records, artifact_hashes = check_f0_blockers_b01_b05_inventory(
        resolved_root, matrix_doc
    )
    semantic_check = check_semantic_matrix_and_ref_integrity(resolved_root, matrix_doc)

    checks = (schema_check, lock_check, blockers_check, semantic_check)
    all_violations: list[Violation] = list(matrix_load_violations)
    for check in checks:
        all_violations.extend(check.violations)

    sorted_violations = _dedupe_and_sort_violations(all_violations)
    passed = len(sorted_violations) == 0 and all(check.passed for check in checks)
    return ReadinessReport(
        mode="readiness",
        repo_root=resolved_root.as_posix(),
        passed=passed,
        status="READY_FOR_INDEPENDENT_F0_REVIEW" if passed else "REJECTED_FAIL_CLOSED",
        checks=checks,
        violations=sorted_violations,
        schemas=schema_records,
        blockers=blocker_records,
        required_artifacts_sha256=artifact_hashes,
    )


def _stage_minimal_f0_workspace(source_root: Path, target_root: Path) -> None:
    """Copia apenas os artefatos normativos da Fase F0 para um diretório temporário isolado."""
    matrix_doc, _ = load_strict_json_file(source_root / ADVERSARIAL_MATRIX_REL)
    paths_to_copy: set[str] = {
        BASELINE_DOC_REL.as_posix(),
        ADVERSARIAL_MATRIX_REL.as_posix(),
        *EXPECTED_AGI_GO_SCHEMAS,
    }
    raw_blockers = matrix_doc.get("blockers")
    if isinstance(raw_blockers, list):
        for entry in raw_blockers:
            if isinstance(entry, dict) and entry.get("id") in EXPECTED_F0_BLOCKER_IDS:
                req_artifacts = entry.get("required_artifacts")
                if isinstance(req_artifacts, list):
                    for rel_path in req_artifacts:
                        if _is_safe_relative_artifact_path(rel_path):
                            paths_to_copy.add(rel_path)

    for rel_path in sorted(paths_to_copy):
        src = source_root / rel_path
        dst = target_root / rel_path
        if not src.is_file():
            raise AgiGoF0ReadinessError(
                "SELF_TEST_FAILED",
                f"artefato base ausente para staging do autoteste: {rel_path}",
            )
        dst.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(src, dst)


def _mutate_missing_schema(tmp_root: Path) -> None:
    (tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]).unlink()


def _mutate_extra_schema(tmp_root: Path) -> None:
    extra_path = tmp_root / CONTRACTS_DIR_REL / "AGI-GO-UNREGISTERED-999.schema.json"
    shutil.copy2(tmp_root / EXPECTED_AGI_GO_SCHEMAS[0], extra_path)


def _mutate_inject_go_file(tmp_root: Path) -> None:
    go_file = tmp_root / "runtime" / "premature_agent.go"
    go_file.parent.mkdir(parents=True, exist_ok=True)
    go_file.write_text("package runtime\n", encoding="utf-8")


def _mutate_implementation_lock(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    matrix_doc["epistemic_locks"]["implementation"] = "AUTHORIZED"
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_promote_b01_closed_verified(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B01":
            entry["status"] = "CLOSED_VERIFIED"
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_x_aos_version(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["version"] = "2.0.0-tampered"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_b01_evidence_status(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B01":
            entry["evidence_status"] = "COLLECTED"
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_promote_b06_closed_verified(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B06":
            entry["status"] = "CLOSED_VERIFIED"
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_evidence_epistemic_label_enum(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["properties"]["epistemic_label"]["enum"][1] = "SPECIFIED_DRAFT"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_aaca_auto_homologation_true(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["aaca_epistemic_mapping"]["auto_homologation_allowed"] = True
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_unresolved_immutable_contract_ref(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["immutable_contract_refs"]["AOS-AUTH-001"] = (
        "https://arkhe.computer/schemas/aos/v1/AOS-UNRESOLVED-FAKE-999.schema.json"
    )
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_empty_matrix_invariants_and_threats(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    matrix_doc["invariants"] = []
    matrix_doc["threats"] = []
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_incomplete_schema_logical_contracts_union(tmp_root: Path) -> None:
    schema_path = tmp_root / DURABLE_EXECUTION_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["logical_contracts"] = [
        item
        for item in schema_doc["x-aos-contract"]["logical_contracts"]
        if item != "EFFECT_OUTCOME"
    ]
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_x_aos_substrate(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["substrate"] = "NON-CANONICAL-SUBSTRATE"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_non_canonical_immutable_contract_ref_key(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    refs = schema_doc["x-aos-contract"]["immutable_contract_refs"]
    auth_uri = refs.pop("AOS-AUTH-001")
    refs["auth"] = auth_uri
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_b05_missing_required_artifact(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B05":
            entry["required_artifacts"] = [
                item
                for item in entry["required_artifacts"]
                if item != "docs/contracts/AGI-GO-MEMORY-UCF-BOUNDARY-001.schema.json"
            ]
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_b02_missing_required_artifact(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B02":
            entry["required_artifacts"] = [
                item
                for item in entry["required_artifacts"]
                if item != "docs/contracts/AOS-AUTH-001.schema.json"
            ]
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_b06_phase_gate_f0(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    for entry in matrix_doc["blockers"]:
        if entry.get("id") == "AGI-GO-B06":
            entry["phase_gate"] = "F0"
            break
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_invariant_threat_broken_traceability(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    matrix_doc["invariants"][0]["threat_ids"] = []
    matrix_doc["threats"][0]["expected_evidence_artifact"] = ""
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_aaca_correspondence_table_premature_homologation(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["aaca_epistemic_mapping"]["correspondence_table"][
        "EXPERIMENTALLY_VALIDATED"
    ] = ["TESTED_PASS", "HOMOLOGATED"]
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_aaca_correspondence_table_drift(tmp_root: Path) -> None:
    schema_path = tmp_root / EVIDENCE_REPLAY_SCHEMA_REL
    schema_doc, _ = load_strict_json_file(schema_path)
    mapping = schema_doc["x-aos-contract"]["aaca_epistemic_mapping"]
    mapping["correspondence_table"]["SPECIFIED"] = ["HOMOLOGATED"]
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_disallowed_line_break(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["properties"]["previous_artifact_digest"]["description"] += "\n"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_matrix_disallowed_line_break_key(tmp_root: Path) -> None:
    matrix_path = tmp_root / ADVERSARIAL_MATRIX_REL
    matrix_doc, _ = load_strict_json_file(matrix_path)
    matrix_doc["extra\rkey"] = "forbidden"
    matrix_path.write_text(
        json.dumps(matrix_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_id_mismatch(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["$id"] = f"{EXPECTED_SCHEMA_ID_PREFIX}AGI-GO-TAMPERED-999.schema.json"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_contract_id_mismatch(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["x-aos-contract"]["contract_id"] = "AGI-GO-TAMPERED-999"
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _mutate_schema_sha256_missing_length_bounds(tmp_root: Path) -> None:
    schema_path = tmp_root / EXPECTED_AGI_GO_SCHEMAS[0]
    schema_doc, _ = load_strict_json_file(schema_path)
    schema_doc["properties"]["previous_artifact_digest"].pop("maxLength", None)
    schema_path.write_text(
        json.dumps(schema_doc, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )


def _make_self_test_cases() -> tuple[tuple[str, bool, str | None, Callable[[Path], None]], ...]:
    return (
        ("clean_f0_baseline_passes", True, None, lambda _root: None),
        (
            "reject_missing_agi_go_schema",
            False,
            "SCHEMA_INVENTORY_MISMATCH",
            _mutate_missing_schema,
        ),
        ("reject_extra_agi_go_schema", False, "SCHEMA_INVENTORY_MISMATCH", _mutate_extra_schema),
        ("reject_injected_go_file", False, "GO_SOURCE_FILE_FORBIDDEN", _mutate_inject_go_file),
        (
            "reject_mutated_implementation_lock",
            False,
            "EPISTEMIC_LOCK_VIOLATION",
            _mutate_implementation_lock,
        ),
        (
            "reject_premature_b01_promotion",
            False,
            "BLOCKER_PREMATURE_PROMOTION",
            _mutate_promote_b01_closed_verified,
        ),
        (
            "reject_schema_x_aos_version_drift",
            False,
            "SCHEMA_METADATA_MISMATCH",
            _mutate_schema_x_aos_version,
        ),
        (
            "reject_b01_evidence_status_promotion",
            False,
            "BLOCKER_PREMATURE_PROMOTION",
            _mutate_b01_evidence_status,
        ),
        (
            "reject_premature_b06_promotion",
            False,
            "BLOCKER_PREMATURE_PROMOTION",
            _mutate_promote_b06_closed_verified,
        ),
        (
            "reject_mutated_epistemic_label_enum",
            False,
            "EPISTEMIC_LADDER_PARITY_VIOLATION",
            _mutate_evidence_epistemic_label_enum,
        ),
        (
            "reject_aaca_auto_homologation_enabled",
            False,
            "AACA_MAPPING_CONTRACT_VIOLATION",
            _mutate_aaca_auto_homologation_true,
        ),
        (
            "reject_unresolved_immutable_contract_ref",
            False,
            "IMMUTABLE_REF_UNRESOLVED",
            _mutate_unresolved_immutable_contract_ref,
        ),
        (
            "reject_emptied_matrix_invariants_and_threats",
            False,
            "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
            _mutate_empty_matrix_invariants_and_threats,
        ),
        (
            "reject_incomplete_schema_logical_contracts_union",
            False,
            "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
            _mutate_incomplete_schema_logical_contracts_union,
        ),
        (
            "reject_schema_x_aos_substrate_drift",
            False,
            "SCHEMA_METADATA_MISMATCH",
            _mutate_schema_x_aos_substrate,
        ),
        (
            "reject_non_canonical_immutable_contract_ref_key",
            False,
            "IMMUTABLE_REF_UNRESOLVED",
            _mutate_non_canonical_immutable_contract_ref_key,
        ),
        (
            "reject_b05_missing_required_artifact",
            False,
            "REQUIRED_ARTIFACT_MISSING",
            _mutate_b05_missing_required_artifact,
        ),
        (
            "reject_aaca_correspondence_table_premature_homologation",
            False,
            "AACA_MAPPING_CONTRACT_VIOLATION",
            _mutate_aaca_correspondence_table_premature_homologation,
        ),
        (
            "reject_b02_missing_required_artifact",
            False,
            "REQUIRED_ARTIFACT_MISSING",
            _mutate_b02_missing_required_artifact,
        ),
        (
            "reject_b06_phase_gate_f0",
            False,
            "BLOCKER_INVENTORY_MISMATCH",
            _mutate_b06_phase_gate_f0,
        ),
        (
            "reject_invariant_threat_broken_traceability",
            False,
            "MATRIX_SEMANTIC_INTEGRITY_VIOLATION",
            _mutate_invariant_threat_broken_traceability,
        ),
        (
            "reject_aaca_correspondence_table_drift",
            False,
            "AACA_MAPPING_CONTRACT_VIOLATION",
            _mutate_aaca_correspondence_table_drift,
        ),
        (
            "reject_schema_disallowed_line_break",
            False,
            "SCHEMA_VALIDATION_FAILED",
            _mutate_schema_disallowed_line_break,
        ),
        (
            "reject_matrix_disallowed_line_break_key",
            False,
            "SCHEMA_VALIDATION_FAILED",
            _mutate_matrix_disallowed_line_break_key,
        ),
        (
            "reject_schema_id_mismatch",
            False,
            "SCHEMA_METADATA_MISMATCH",
            _mutate_schema_id_mismatch,
        ),
        (
            "reject_schema_contract_id_mismatch",
            False,
            "SCHEMA_METADATA_MISMATCH",
            _mutate_schema_contract_id_mismatch,
        ),
        (
            "reject_schema_sha256_missing_length_bounds",
            False,
            "SCHEMA_VALIDATION_FAILED",
            _mutate_schema_sha256_missing_length_bounds,
        ),
    )


def run_self_test(repo_root: Path = REPO_ROOT_DEFAULT) -> ReadinessReport:
    """Executa validação do repositório + autoteste negativo isolado sem uso de `assert`."""
    resolved_root = repo_root.resolve()
    if not _HAS_JSONSCHEMA or Draft202012Validator is None:
        return ReadinessReport(
            mode="self_test",
            repo_root=resolved_root.as_posix(),
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            checks=(),
            violations=(
                Violation(
                    "DEPENDENCY_MISSING",
                    "dependência obrigatória 'jsonschema' ausente; validação Draft 2020-12 "
                    "(Draft202012Validator.check_schema) indisponível (fail-closed)",
                ),
            ),
        )
    baseline_report = verify_f0_readiness(resolved_root)

    violations: list[Violation] = list(baseline_report.violations)
    case_records: list[dict[str, Any]] = []
    cases_passed = 0
    cases_failed = 0

    for case_id, expect_pass, expected_code, mutator in _make_self_test_cases():
        with tempfile.TemporaryDirectory(prefix="agi-go-f0-selftest-") as tmp_dir:
            tmp_root = Path(tmp_dir)
            _stage_minimal_f0_workspace(resolved_root, tmp_root)
            mutator(tmp_root)
            case_report = verify_f0_readiness(tmp_root)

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
                    "SELF_TEST_FAILED",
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

    self_test_violations = _dedupe_and_sort_violations(
        [v for v in violations if v.code == "SELF_TEST_FAILED"]
    )
    self_test_check = CheckResult(
        name="self_test_negative_mutations",
        passed=cases_failed == 0 and len(self_test_violations) == 0,
        code="OK" if cases_failed == 0 and len(self_test_violations) == 0 else "FAIL_CLOSED",
        violations=self_test_violations,
        details={
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
        },
    )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = baseline_report.passed and self_test_check.passed and len(sorted_violations) == 0
    return ReadinessReport(
        mode="self_test",
        repo_root=resolved_root.as_posix(),
        passed=passed,
        status="VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED",
        checks=(*baseline_report.checks, self_test_check),
        violations=sorted_violations,
        schemas=baseline_report.schemas,
        blockers=baseline_report.blockers,
        required_artifacts_sha256=baseline_report.required_artifacts_sha256,
        self_test_summary={
            "baseline_verified": baseline_report.passed,
            "cases": case_records,
            "cases_failed": cases_failed,
            "cases_passed": cases_passed,
            "cases_total": len(case_records),
        },
    )


def format_report_json(report: ReadinessReport) -> str:
    """Serializa o relatório em JSON determinístico com chaves ordenadas."""
    return json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed de prontidão da Fase F0 do AGI.go "
            "(compatível com python3 -O, somente leitura)."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa validação do repositório e bateria negativa embutida em diretório "
            "temporário comprovando rejeição fail-closed sem usar assert."
        ),
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório estruturado em JSON determinístico (sort_keys=True).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    mode = "self_test" if args.self_test else "readiness"

    try:
        report = run_self_test(repo_root) if args.self_test else verify_f0_readiness(repo_root)
    except AgiGoF0ReadinessError as exc:
        report = ReadinessReport(
            mode=mode,
            repo_root=repo_root.as_posix(),
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            checks=(),
            violations=(Violation(exc.code, str(exc)),),
        )

    if args.as_json:
        print(format_report_json(report))
    else:
        label = "PASS" if report.passed else "FAIL_CLOSED"
        print(f"[{label}] {CONTRACT_ID} (mode={report.mode}, status={report.status})")
        for check in report.checks:
            check_label = "PASS" if check.passed else "FAIL"
            print(f"  - [{check_label}] {check.name} ({check.code})")
        for violation in report.violations:
            print(f"  ! [{violation.code}] {violation.message}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
