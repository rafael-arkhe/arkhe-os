#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do corpus pós-G0 (`AOS-HW-001..AOS-EVIDENCE-001`).

Valida em modo fail-closed (sem uso de `assert`, compatível com `python3 -O`):
1. Leitura JSON estrita (`loads_strict_json`, `load_strict_json_file`) rejeitando UTF-8 BOM,
   chaves duplicadas e constantes numéricas não finitas (`NaN`, `Infinity`, `-Infinity`).
2. Fechamento estrutural Draft 2020-12 (`additionalProperties: false` em todos os nós de
   objeto fora de `if/then/else` e `x-aos-contract`) e travas epistêmicas dos 8 schemas
   pós-G0 (`AOS-HW-001`, `AOS-BOOT-001`, `AOS-PROC-001`, `AOS-MEM-001`, `AOS-IPC-001`,
   `AOS-DEV-001`, `AOS-FS-001`, `AOS-EVIDENCE-001`).
3. Validação cruzada do corpus `docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json`:
   - paridade exata do catálogo de 8 contratos pós-G0 e das 40 fixtures `AOS-FX-001..040`;
   - paridade exata entre `contracts[*].declared_fixtures` e `x-aos-contract.fixtures`
     em cada um dos 8 schemas;
   - cobertura integral de todos os 8 contratos (casos positivos e negativos), de todos os
     pares `(contract_id, fixture_id)` declarados e de todas as 40 fixtures `AOS-FX-001..040`;
   - conformidade positiva (`expected_valid = true`) e rejeição fail-closed
     (`expected_valid = false`) de cada payload contra o respectivo schema Draft 2020-12.
4. Autoteste determinístico offline (`--self-test`) com mutações negativas em memória,
   emitindo saída JSON determinística (`--json`).
"""

from __future__ import annotations

import argparse
import copy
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

CORPUS_ID = "AOS-POST-G0-FIXTURES-v0.1"
CORPUS_SCHEMA_VERSION = "aos.post_g0.fixtures.v0.1"
VERIFIER_REPORT_SCHEMA_VERSION = "aos.post_g0.fixtures.verifier_report.v0.1"
DEFAULT_CORPUS_REL = Path("docs/contracts/fixtures/aos-post-g0-fixtures-v0.1.json")
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
PREF_PEI_DISCLAIMER = "PREF/PEI != prova criptográfica ou garantia formal de não-vazamento"

POST_G0_CONTRACTS: tuple[str, ...] = (
    "AOS-HW-001",
    "AOS-BOOT-001",
    "AOS-PROC-001",
    "AOS-MEM-001",
    "AOS-IPC-001",
    "AOS-DEV-001",
    "AOS-FS-001",
    "AOS-EVIDENCE-001",
)
POST_G0_CONTRACT_SCHEMAS: dict[str, str] = {
    contract_id: f"docs/contracts/{contract_id}.schema.json" for contract_id in POST_G0_CONTRACTS
}
SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
WAVE_2_TO_4_CONTRACTS: frozenset[str] = frozenset(
    {
        "AOS-PROC-001",
        "AOS-MEM-001",
        "AOS-IPC-001",
        "AOS-DEV-001",
        "AOS-FS-001",
        "AOS-EVIDENCE-001",
    }
)
REQUIRED_FIXTURES: tuple[str, ...] = tuple(f"AOS-FX-{i:03d}" for i in range(1, 41))
ALLOWED_TEST_LEVELS: frozenset[str] = frozenset({"T0", "T1", "T2", "T3", "T4", "T5", "T6", "T7"})

EXPECTED_CORPUS_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "implementation_status": "NOT_AUTHORIZED",
    "tests_status": "NOT_RUN",
    "homologation_status": "NOT_ESTABLISHED",
    "reproduction_status": "PENDING",
    "freeze_status": "FREEZE_NOT_AUTHORIZED",
    "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
    "json_schema_accepted_ne_homologated": "JSON_SCHEMA_ACCEPTED != HOMOLOGATION_ESTABLISHED",
}


class PostG0VerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura JSON estrita, CLI ou arquivo."""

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
    """Resumo JSON determinístico emitido pelo verificador pós-G0."""

    mode: str
    passed: bool
    status: str
    corpus_path: str
    corpus_sha256: str
    contracts_verified: tuple[str, ...]
    schema_sha256: dict[str, str]
    fixture_catalog: tuple[str, ...]
    violations: tuple[Violation, ...]
    coverage_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contracts_verified": list(self.contracts_verified),
            "corpus_id": CORPUS_ID,
            "corpus_path": self.corpus_path,
            "corpus_sha256": self.corpus_sha256,
            "fixture_catalog": list(self.fixture_catalog),
            "mode": self.mode,
            "passed": self.passed,
            "pref_pei_epistemic_lock": PREF_PEI_DISCLAIMER,
            "schema_sha256": dict(sorted(self.schema_sha256.items())),
            "schema_version": VERIFIER_REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [v.to_dict() for v in self.violations],
        }
        if self.coverage_summary is not None:
            payload["coverage_summary"] = self.coverage_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return isinstance(value, str) and bool(SHA256_PREFIXED_RE.fullmatch(value))


def compute_canonical_json_sha256(payload: Any) -> str:
    """Calcula SHA-256 determinístico (`sha256:<hex>`) sobre JSON canônico compacto UTF-8."""
    encoded = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode(
        "utf-8"
    )
    return f"sha256:{hashlib.sha256(encoded).hexdigest()}"


def _reject_non_finite_constant(token: str) -> Any:
    raise PostG0VerifierError(
        "STRICT_JSON_VIOLATION",
        f"constante numérica não finita proibida em JSON: {token!r}",
    )


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise PostG0VerifierError(
                "STRICT_JSON_VIOLATION",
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
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"JSON inválido: {exc}",
        ) from exc


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON como objeto estrito sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"arquivo JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    if not raw_text.strip():
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"arquivo JSON vazio em {path.as_posix()}",
        )

    parsed = loads_strict_json(raw_text)
    if not isinstance(parsed, dict):
        raise PostG0VerifierError(
            "STRICT_JSON_VIOLATION",
            f"raiz JSON deve ser objeto em {path.as_posix()}",
        )
    return parsed, digest


def _is_inside_conditional_branch(pointer: str) -> bool:
    segments = [seg for seg in pointer.split("/") if seg]
    return any(seg in {"if", "then", "else"} for seg in segments)


def _check_all_object_nodes_closed(
    node: Any,
    pointer: str,
    contract_id: str,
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
                        f"{contract_id}: nó de objeto sem additionalProperties=false em "
                        f"{pointer or '/'}",
                    )
                )
        for key, value in node.items():
            if key == "x-aos-contract":
                continue
            _check_all_object_nodes_closed(value, f"{pointer}/{key}", contract_id, violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_all_object_nodes_closed(item, f"{pointer}/{idx}", contract_id, violations)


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


def validate_post_g0_schema(contract_id: str, schema: dict[str, Any]) -> list[Violation]:
    """Valida fechamento Draft 2020-12 e travas epistêmicas `x-aos-contract` de um schema pós-G0."""
    violations: list[Violation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"{contract_id}: $schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, "
                f"obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"{contract_id}: schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_all_object_nodes_closed(schema, "", contract_id, violations)

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            Violation(
                "SCHEMA_VALIDATION_FAILED",
                f"{contract_id}: metadado obrigatório x-aos-contract ausente ou inválido",
            )
        )
        return violations

    if meta.get("contract_id") != contract_id:
        violations.append(
            Violation(
                "CONTRACT_CATALOG_MISMATCH",
                f"{contract_id}: x-aos-contract.contract_id divergente: "
                f"obtido {meta.get('contract_id')!r}",
            )
        )

    if meta.get("epistemic_status") != "SPECIFIED_DRAFT":
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATED",
                f"{contract_id}: epistemic_status deve ser 'SPECIFIED_DRAFT', "
                f"obtido {meta.get('epistemic_status')!r}",
            )
        )

    if meta.get("substrate") != CANONICAL_SUBSTRATE:
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATED",
                f"{contract_id}: substrate deve ser {CANONICAL_SUBSTRATE!r}, "
                f"obtido {meta.get('substrate')!r}",
            )
        )

    microkernel_note = meta.get("future_microkernel_research")
    if (
        not isinstance(microkernel_note, str)
        or "seL4" not in microkernel_note
        or "AOS-MICROKERNEL" not in microkernel_note
    ):
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATED",
                f"{contract_id}: future_microkernel_research deve manter seL4 em AOS-MICROKERNEL",
            )
        )

    if contract_id in WAVE_2_TO_4_CONTRACTS:
        if meta.get("implementation_status") != "NOT_AUTHORIZED":
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_VIOLATED",
                    f"{contract_id}: implementation_status deve ser 'NOT_AUTHORIZED', "
                    f"obtido {meta.get('implementation_status')!r}",
                )
            )
        if meta.get("freeze_status") != "FREEZE_NOT_AUTHORIZED":
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_VIOLATED",
                    f"{contract_id}: freeze_status deve ser 'FREEZE_NOT_AUTHORIZED', "
                    f"obtido {meta.get('freeze_status')!r}",
                )
            )

    if contract_id == "AOS-EVIDENCE-001":
        if meta.get("pref_pei_epistemic_lock") != PREF_PEI_DISCLAIMER:
            violations.append(
                Violation(
                    "EPISTEMIC_LOCK_VIOLATED",
                    f"{contract_id}: pref_pei_epistemic_lock divergente da trava literal PREF/PEI",
                )
            )

    schema_fixtures = meta.get("fixtures")
    if not isinstance(schema_fixtures, list) or not schema_fixtures:
        violations.append(
            Violation(
                "CONTRACT_FIXTURE_CATALOG_MISMATCH",
                f"{contract_id}: x-aos-contract.fixtures deve ser lista não vazia",
            )
        )

    return violations


def load_post_g0_schemas(repo_root: Path) -> tuple[dict[str, dict[str, Any]], dict[str, str]]:
    """Carrega em modo estrito os 8 schemas pós-G0 e retorna `(schemas, digests)`."""
    schemas: dict[str, dict[str, Any]] = {}
    digests: dict[str, str] = {}
    for contract_id in POST_G0_CONTRACTS:
        schema_path = repo_root / "docs" / "contracts" / f"{contract_id}.schema.json"
        schema_doc, digest = load_strict_json_file(schema_path)
        schemas[contract_id] = schema_doc
        digests[contract_id] = digest
    return schemas, digests


def verify_post_g0_corpus_in_memory(
    corpus: dict[str, Any],
    schemas: dict[str, dict[str, Any]],
    *,
    corpus_path: str,
    corpus_sha256: str,
    schema_sha256: dict[str, str],
) -> VerificationReport:
    """Executa validação cruzada completa do corpus pós-G0 contra os 8 schemas em memória."""
    violations: list[Violation] = []

    if set(schemas.keys()) != set(POST_G0_CONTRACTS):
        violations.append(
            Violation(
                "CONTRACT_CATALOG_MISMATCH",
                "conjunto de schemas carregados diverge dos 8 contratos pós-G0 canônicos",
            )
        )

    validators: dict[str, Draft202012Validator] = {}
    schema_declared_fixtures: dict[str, tuple[str, ...]] = {}
    for contract_id in POST_G0_CONTRACTS:
        schema_doc = schemas.get(contract_id)
        if not isinstance(schema_doc, dict):
            violations.append(
                Violation(
                    "CONTRACT_CATALOG_MISMATCH",
                    f"schema ausente para contrato obrigatório: {contract_id}",
                )
            )
            continue
        schema_violations = validate_post_g0_schema(contract_id, schema_doc)
        violations.extend(schema_violations)
        try:
            validators[contract_id] = Draft202012Validator(schema_doc)
        except SchemaError as exc:
            violations.append(
                Violation(
                    "SCHEMA_VALIDATION_FAILED",
                    f"{contract_id}: falha ao instanciar validador Draft 2020-12: {exc.message}",
                )
            )
        raw_fx = schema_doc.get("x-aos-contract", {}).get("fixtures")
        if isinstance(raw_fx, list) and all(isinstance(item, str) for item in raw_fx):
            schema_declared_fixtures[contract_id] = tuple(raw_fx)
        else:
            schema_declared_fixtures[contract_id] = ()

    # 1. Metadados e travas epistêmicas do corpus.
    if corpus.get("corpus_id") != CORPUS_ID:
        violations.append(
            Violation(
                "CORPUS_METADATA_INVALID",
                f"corpus_id deve ser {CORPUS_ID!r}, obtido {corpus.get('corpus_id')!r}",
            )
        )
    if corpus.get("schema_version") != CORPUS_SCHEMA_VERSION:
        violations.append(
            Violation(
                "CORPUS_METADATA_INVALID",
                f"schema_version deve ser {CORPUS_SCHEMA_VERSION!r}, "
                f"obtido {corpus.get('schema_version')!r}",
            )
        )
    if corpus.get("json_schema_draft") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "CORPUS_METADATA_INVALID",
                f"json_schema_draft deve ser {JSON_SCHEMA_DRAFT_2020_12!r}",
            )
        )
    if corpus.get("substrate") != CANONICAL_SUBSTRATE:
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATED",
                f"corpus.substrate deve ser {CANONICAL_SUBSTRATE!r}, "
                f"obtido {corpus.get('substrate')!r}",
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
                "EPISTEMIC_LOCK_VIOLATED",
                "corpus.future_microkernel_research deve preservar seL4 em AOS-MICROKERNEL",
            )
        )

    ep_locks = corpus.get("epistemic_locks")
    if not isinstance(ep_locks, dict):
        violations.append(
            Violation(
                "EPISTEMIC_LOCK_VIOLATED",
                "bloco obrigatório corpus.epistemic_locks ausente ou inválido",
            )
        )
    else:
        for lock_key, expected_val in EXPECTED_CORPUS_EPISTEMIC_LOCKS.items():
            if ep_locks.get(lock_key) != expected_val:
                violations.append(
                    Violation(
                        "EPISTEMIC_LOCK_VIOLATED",
                        f"epistemic_locks.{lock_key} divergente: esperado {expected_val!r}, "
                        f"obtido {ep_locks.get(lock_key)!r}",
                    )
                )

    # 2. Catálogo fechado de contratos no corpus vs. 8 schemas pós-G0.
    corpus_contracts = corpus.get("contracts")
    if not isinstance(corpus_contracts, list):
        violations.append(
            Violation(
                "CONTRACT_CATALOG_MISMATCH",
                "corpus.contracts ausente ou não é lista",
            )
        )
    else:
        seen_contracts: list[str] = []
        for idx, entry in enumerate(corpus_contracts):
            if not isinstance(entry, dict):
                violations.append(
                    Violation(
                        "CONTRACT_CATALOG_MISMATCH",
                        f"corpus.contracts[{idx}] deve ser objeto",
                    )
                )
                continue
            cid = entry.get("contract_id")
            if not isinstance(cid, str) or cid not in POST_G0_CONTRACTS:
                violations.append(
                    Violation(
                        "CONTRACT_CATALOG_MISMATCH",
                        f"contrato desconhecido ou fora do escopo pós-G0 em contracts[{idx}]: {cid!r}",
                    )
                )
                continue
            seen_contracts.append(cid)
            expected_path = f"docs/contracts/{cid}.schema.json"
            if entry.get("schema_path") != expected_path:
                violations.append(
                    Violation(
                        "CONTRACT_CATALOG_MISMATCH",
                        f"{cid}: schema_path esperado {expected_path!r}, "
                        f"obtido {entry.get('schema_path')!r}",
                    )
                )
            declared_fx = entry.get("declared_fixtures")
            expected_fx = schema_declared_fixtures.get(cid, ())
            if not isinstance(declared_fx, list) or tuple(declared_fx) != expected_fx:
                violations.append(
                    Violation(
                        "CONTRACT_FIXTURE_CATALOG_MISMATCH",
                        f"{cid}: declared_fixtures no corpus diverge de x-aos-contract.fixtures "
                        f"(esperado {list(expected_fx)}, obtido {declared_fx!r})",
                    )
                )
        if tuple(seen_contracts) != POST_G0_CONTRACTS:
            violations.append(
                Violation(
                    "CONTRACT_CATALOG_MISMATCH",
                    f"corpus.contracts deve listar exatamente os 8 contratos pós-G0 em ordem "
                    f"canônica; obtido {seen_contracts!r}",
                )
            )

    # 3. Catálogo fechado das 40 fixtures AOS-FX-001..040 e digests canônicos dos 8 schemas.
    fixture_catalog = corpus.get("fixture_catalog")
    if not isinstance(fixture_catalog, list) or tuple(fixture_catalog) != REQUIRED_FIXTURES:
        violations.append(
            Violation(
                "INCOMPLETE_FIXTURE_COVERAGE",
                "corpus.fixture_catalog deve conter exatamente as 40 fixtures ordenadas "
                "AOS-FX-001..AOS-FX-040",
            )
        )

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
    for contract_id, rel_schema in POST_G0_CONTRACT_SCHEMAS.items():
        live_digest = schema_sha256.get(contract_id)
        declared_digest = declared_schema_digests.get(rel_schema)
        if live_digest is not None and declared_digest != live_digest:
            violations.append(
                Violation(
                    "POST_G0_SCHEMA_DIGEST_MISMATCH",
                    f"digest SHA-256 divergente para {rel_schema}: "
                    f"declarado={declared_digest!r}, calculado={live_digest!r}",
                )
            )

    # 4. Validação cruzada de cada caso de fixture contra o respectivo schema Draft 2020-12.
    cases_raw = corpus.get("cases")
    per_contract_counts: dict[str, dict[str, int]] = {
        cid: {"negative": 0, "positive": 0, "total": 0} for cid in POST_G0_CONTRACTS
    }
    covered_fixtures: set[str] = set()
    covered_pairs: set[tuple[str, str]] = set()
    cases_positive = 0
    cases_negative = 0
    cases_passed = 0
    cases_failed = 0

    if not isinstance(cases_raw, list) or len(cases_raw) == 0:
        violations.append(
            Violation(
                "INCOMPLETE_FIXTURE_COVERAGE",
                "corpus.cases deve ser uma lista não vazia de casos de validação",
            )
        )
    else:
        if corpus.get("total_cases") != len(cases_raw):
            violations.append(
                Violation(
                    "CORPUS_METADATA_INVALID",
                    f"corpus.total_cases ({corpus.get('total_cases')!r}) diverge de "
                    f"len(cases) ({len(cases_raw)})",
                )
            )
        seen_case_ids: set[str] = set()
        for idx, case in enumerate(cases_raw):
            if not isinstance(case, dict):
                cases_failed += 1
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"cases[{idx}] deve ser objeto",
                    )
                )
                continue

            case_ok = True
            case_id = case.get("case_id")
            if not isinstance(case_id, str) or not case_id.strip():
                case_ok = False
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"cases[{idx}].case_id deve ser string não vazia",
                    )
                )
                case_id = f"cases[{idx}]"
            elif case_id in seen_case_ids:
                case_ok = False
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"case_id duplicado no corpus: {case_id!r}",
                    )
                )
            else:
                seen_case_ids.add(case_id)

            cid = case.get("contract_id")
            if not isinstance(cid, str) or cid not in POST_G0_CONTRACTS:
                cases_failed += 1
                violations.append(
                    Violation(
                        "CONTRACT_CATALOG_MISMATCH",
                        f"{case_id}: contract_id inválido {cid!r}",
                    )
                )
                continue

            expected_schema_path = POST_G0_CONTRACT_SCHEMAS[cid]
            if case.get("schema_path") != expected_schema_path:
                case_ok = False
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"{case_id}: schema_path esperado {expected_schema_path!r}, "
                        f"obtido {case.get('schema_path')!r}",
                    )
                )

            fx_id = case.get("fixture_id")
            if not isinstance(fx_id, str) or fx_id not in REQUIRED_FIXTURES:
                cases_failed += 1
                violations.append(
                    Violation(
                        "INCOMPLETE_FIXTURE_COVERAGE",
                        f"{case_id}: fixture_id fora do catálogo AOS-FX-001..040: {fx_id!r}",
                    )
                )
                continue

            if fx_id not in schema_declared_fixtures.get(cid, ()):
                case_ok = False
                violations.append(
                    Violation(
                        "CONTRACT_FIXTURE_CATALOG_MISMATCH",
                        f"{case_id}: fixture {fx_id} não declarada em {cid} x-aos-contract.fixtures",
                    )
                )

            test_level = case.get("test_level")
            if not isinstance(test_level, str) or test_level not in ALLOWED_TEST_LEVELS:
                case_ok = False
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"{case_id}: test_level inválido {test_level!r}",
                    )
                )

            expected_valid = case.get("expected_valid")
            if not isinstance(expected_valid, bool):
                cases_failed += 1
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"{case_id}: expected_valid deve ser booleano",
                    )
                )
                continue

            payload = case.get("payload")
            if not isinstance(payload, dict):
                cases_failed += 1
                violations.append(
                    Violation(
                        "FIXTURE_CASE_INVALID",
                        f"{case_id}: payload deve ser objeto JSON",
                    )
                )
                continue

            declared_payload_sha = case.get("payload_sha256")
            computed_payload_sha = compute_canonical_json_sha256(payload)
            if not _is_valid_sha256_prefixed(declared_payload_sha) or (
                declared_payload_sha != computed_payload_sha
            ):
                case_ok = False
                violations.append(
                    Violation(
                        "POST_G0_DIGEST_MISMATCH",
                        f"{case_id}: payload_sha256 divergente "
                        f"(declarado={declared_payload_sha!r}, calculado={computed_payload_sha!r})",
                    )
                )

            covered_fixtures.add(fx_id)
            covered_pairs.add((cid, fx_id))
            per_contract_counts[cid]["total"] += 1
            if expected_valid:
                cases_positive += 1
                per_contract_counts[cid]["positive"] += 1
            else:
                cases_negative += 1
                per_contract_counts[cid]["negative"] += 1

            validator = validators.get(cid)
            if validator is None:
                case_ok = False
            else:
                errors = sorted(
                    validator.iter_errors(payload),
                    key=lambda err: (
                        "/".join(str(p) for p in err.absolute_path),
                        err.validator,
                        err.message,
                    ),
                )
                is_valid = len(errors) == 0
                if expected_valid and not is_valid:
                    case_ok = False
                    first_err = errors[0].message
                    violations.append(
                        Violation(
                            "FIXTURE_EXPECTED_VALID_FAILED",
                            f"{case_id}: fixture positiva falhou na validação de {cid}: {first_err}",
                        )
                    )
                elif not expected_valid and is_valid:
                    case_ok = False
                    violations.append(
                        Violation(
                            "FIXTURE_EXPECTED_INVALID_PASSED",
                            f"{case_id}: fixture negativa foi aceita indevidamente por {cid}",
                        )
                    )

            if case_ok:
                cases_passed += 1
            else:
                cases_failed += 1

    # 5. Cobertura integral dos 8 contratos, pares (contract_id, fixture_id) e 40 fixtures.
    for req_fx in REQUIRED_FIXTURES:
        if req_fx not in covered_fixtures:
            violations.append(
                Violation(
                    "INCOMPLETE_FIXTURE_COVERAGE",
                    f"fixture obrigatória ausente em corpus.cases: {req_fx}",
                )
            )

    for cid in POST_G0_CONTRACTS:
        counts = per_contract_counts[cid]
        if counts["positive"] == 0 or counts["negative"] == 0:
            violations.append(
                Violation(
                    "INCOMPLETE_CONTRACT_COVERAGE",
                    f"{cid}: exige ao menos 1 caso positivo e 1 caso negativo "
                    f"(obtido positive={counts['positive']}, negative={counts['negative']})",
                )
            )
        for declared_fx in schema_declared_fixtures.get(cid, ()):
            if (cid, declared_fx) not in covered_pairs:
                violations.append(
                    Violation(
                        "INCOMPLETE_FIXTURE_COVERAGE",
                        f"par obrigatório ({cid}, {declared_fx}) sem caso em corpus.cases",
                    )
                )

    sorted_violations = _dedupe_and_sort_violations(violations)
    passed = len(sorted_violations) == 0 and cases_failed == 0
    ep_locks_snapshot = (
        {
            "epistemic_status": ep_locks.get("epistemic_status"),
            "freeze_status": ep_locks.get("freeze_status"),
            "homologation_status": ep_locks.get("homologation_status"),
            "implementation_status": ep_locks.get("implementation_status"),
        }
        if isinstance(ep_locks, dict)
        else {}
    )
    return VerificationReport(
        mode="corpus",
        passed=passed,
        status="VERIFIED_CORPUS" if passed else "REJECTED_FAIL_CLOSED",
        corpus_path=corpus_path,
        corpus_sha256=corpus_sha256,
        contracts_verified=POST_G0_CONTRACTS,
        schema_sha256=schema_sha256,
        fixture_catalog=REQUIRED_FIXTURES,
        violations=sorted_violations,
        coverage_summary={
            "cases_failed": cases_failed,
            "cases_negative": cases_negative,
            "cases_passed": cases_passed,
            "cases_positive": cases_positive,
            "cases_total": cases_passed + cases_failed,
            "contracts_count": len(POST_G0_CONTRACTS),
            "epistemic_locks": ep_locks_snapshot,
            "fixtures_covered_count": len(covered_fixtures),
            "fixtures_expected_count": len(REQUIRED_FIXTURES),
            "per_contract_counts": per_contract_counts,
        },
    )


def verify_post_g0_corpus(repo_root: Path, corpus_path: Path) -> VerificationReport:
    """Lê o corpus e os 8 schemas pós-G0 do disco em modo estrito e valida em modo fail-closed."""
    resolved_root = repo_root.resolve()
    corpus, corpus_sha = load_strict_json_file(corpus_path)
    schemas, schema_sha256 = load_post_g0_schemas(resolved_root)
    return verify_post_g0_corpus_in_memory(
        corpus,
        schemas,
        corpus_path=corpus_path.as_posix(),
        corpus_sha256=corpus_sha,
        schema_sha256=schema_sha256,
    )


def verify_post_g0_fixtures(
    repo_root: Path,
    fixtures_path: Path | None = None,
) -> VerificationReport:
    """Interface pública estável para validação fail-closed do corpus pós-G0 (`AOS-FX-001..040`)."""
    resolved_root = repo_root.resolve()
    if not resolved_root.is_dir():
        raise PostG0VerifierError(
            "POST_G0_REPO_ROOT_INVALID",
            f"raiz de repositório ausente ou inválida: {repo_root.as_posix()}",
        )
    target_fixtures = (
        fixtures_path.resolve()
        if fixtures_path is not None
        else (resolved_root / DEFAULT_CORPUS_REL)
    )
    return verify_post_g0_corpus(resolved_root, target_fixtures)


def run_self_test(repo_root: Path, corpus_path: Path) -> VerificationReport:
    """Executa autoteste determinístico offline (sem `assert`, compatível com `python3 -O`)."""
    resolved_root = repo_root.resolve()
    corpus, corpus_sha = load_strict_json_file(corpus_path)
    schemas, schema_sha256 = load_post_g0_schemas(resolved_root)

    base_report = verify_post_g0_corpus_in_memory(
        corpus,
        schemas,
        corpus_path=corpus_path.as_posix(),
        corpus_sha256=corpus_sha,
        schema_sha256=schema_sha256,
    )
    violations: list[Violation] = list(base_report.violations)
    self_test_results: list[dict[str, Any]] = []

    def _run_negative_mutation(
        name: str,
        expected_code: str,
        mutator: Callable[[dict[str, Any], dict[str, dict[str, Any]]], None],
    ) -> None:
        mutated_corpus = copy.deepcopy(corpus)
        mutated_schemas = copy.deepcopy(schemas)
        mutator(mutated_corpus, mutated_schemas)
        res = verify_post_g0_corpus_in_memory(
            mutated_corpus,
            mutated_schemas,
            corpus_path=corpus_path.as_posix(),
            corpus_sha256=corpus_sha,
            schema_sha256=schema_sha256,
        )
        codes = {v.code for v in res.violations}
        ok = (not res.passed) and (expected_code in codes)
        self_test_results.append(
            {
                "case": name,
                "expected_code": expected_code,
                "observed_codes": sorted(codes),
                "passed": ok,
            }
        )
        if not ok:
            violations.append(
                Violation(
                    "SELF_TEST_FAILED",
                    f"caso negativo de autoteste {name!r} falhou: esperado {expected_code!r}, "
                    f"obtido passed={res.passed} codes={sorted(codes)}",
                )
            )

    # 1. Remoção de uma fixture obrigatória (AOS-FX-040) deve falhar fechado.
    def _drop_fx040(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        c["cases"] = [item for item in c["cases"] if item.get("fixture_id") != "AOS-FX-040"]
        c["total_cases"] = len(c["cases"])

    _run_negative_mutation("drop_fixture_aos_fx_040", "INCOMPLETE_FIXTURE_COVERAGE", _drop_fx040)

    # 2. Inversão de expectativa em caso positivo (expected_valid -> False).
    def _flip_positive(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        for item in c["cases"]:
            if item.get("expected_valid") is True:
                item["expected_valid"] = False
                break

    _run_negative_mutation(
        "flip_positive_case_to_invalid", "FIXTURE_EXPECTED_INVALID_PASSED", _flip_positive
    )

    # 3. Inversão de expectativa em caso negativo (expected_valid -> True).
    def _flip_negative(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        for item in c["cases"]:
            if item.get("expected_valid") is False:
                item["expected_valid"] = True
                break

    _run_negative_mutation(
        "flip_negative_case_to_valid", "FIXTURE_EXPECTED_VALID_FAILED", _flip_negative
    )

    # 4. Adulteração de trava epistêmica (FREEZE_AUTHORIZED no corpus).
    def _tamper_epistemic(c: dict[str, Any], _s: dict[str, dict[str, Any]]) -> None:
        c["epistemic_locks"]["freeze_status"] = "FREEZE_AUTHORIZED"

    _run_negative_mutation(
        "tamper_epistemic_freeze_lock", "EPISTEMIC_LOCK_VIOLATED", _tamper_epistemic
    )

    # 5. Abertura de nó de objeto em schema pós-G0 (additionalProperties: true).
    def _open_schema_object(_c: dict[str, Any], s: dict[str, dict[str, Any]]) -> None:
        s["AOS-PROC-001"]["additionalProperties"] = True

    _run_negative_mutation(
        "open_schema_additional_properties", "UNKNOWN_FIELD_REJECTED", _open_schema_object
    )

    # 6. Drift entre x-aos-contract.fixtures do schema e declared_fixtures do corpus.
    def _drift_schema_fixtures(_c: dict[str, Any], s: dict[str, dict[str, Any]]) -> None:
        s["AOS-HW-001"]["x-aos-contract"]["fixtures"] = ["AOS-FX-025", "AOS-FX-027"]

    _run_negative_mutation(
        "drift_contract_fixture_catalog",
        "CONTRACT_FIXTURE_CATALOG_MISMATCH",
        _drift_schema_fixtures,
    )

    # 7. Validação de JSON estrito: chaves duplicadas e NaN devem ser rejeitados.
    for strict_name, bad_raw in (
        ("strict_json_duplicate_keys", '{"a": 1, "a": 2}'),
        ("strict_json_nan_constant", '{"a": NaN}'),
    ):
        caught_code = ""
        try:
            loads_strict_json(bad_raw)
        except PostG0VerifierError as exc:
            caught_code = exc.code
        ok = caught_code == "STRICT_JSON_VIOLATION"
        self_test_results.append(
            {
                "case": strict_name,
                "expected_code": "STRICT_JSON_VIOLATION",
                "observed_codes": [caught_code] if caught_code else [],
                "passed": ok,
            }
        )
        if not ok:
            violations.append(
                Violation(
                    "SELF_TEST_FAILED",
                    f"caso de JSON estrito {strict_name!r} não rejeitou com STRICT_JSON_VIOLATION",
                )
            )

    sorted_violations = _dedupe_and_sort_violations(violations)
    cases_passed = sum(1 for item in self_test_results if item["passed"])
    cases_total = len(self_test_results)
    passed = base_report.passed and len(sorted_violations) == 0

    return VerificationReport(
        mode="self_test",
        passed=passed,
        status="VERIFIED_SELF_TEST" if passed else "REJECTED_FAIL_CLOSED",
        corpus_path=corpus_path.as_posix(),
        corpus_sha256=corpus_sha,
        contracts_verified=POST_G0_CONTRACTS,
        schema_sha256=schema_sha256,
        fixture_catalog=REQUIRED_FIXTURES,
        violations=sorted_violations,
        coverage_summary=base_report.coverage_summary,
        self_test_summary={
            "cases": self_test_results,
            "cases_failed": cases_total - cases_passed,
            "cases_passed": cases_passed,
            "cases_total": cases_total,
            "corpus_verified": base_report.passed,
        },
    )


def format_report_json(report: VerificationReport) -> str:
    """Serializa `VerificationReport` em JSON determinístico."""
    return json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False)


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed dos 8 schemas pós-G0 "
            "(AOS-HW-001..AOS-EVIDENCE-001) e 40 fixtures (AOS-FX-001..040), "
            "compatível com python3 -O."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=Path(__file__).resolve().parents[1],
        help="Raiz do repositório arkhe-os.",
    )
    parser.add_argument(
        "--corpus",
        type=Path,
        default=None,
        help="Caminho opcional para aos-post-g0-fixtures-v0.1.json.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa autoteste determinístico offline (fail-closed) sobre o corpus, "
            "os 8 schemas pós-G0 e mutações negativas em memória."
        ),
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

    corpus_path = args.corpus if args.corpus is not None else (args.repo_root / DEFAULT_CORPUS_REL)
    mode = "self_test" if args.self_test else "corpus"

    try:
        if args.self_test:
            report = run_self_test(args.repo_root, corpus_path)
        else:
            report = verify_post_g0_corpus(args.repo_root, corpus_path)
    except PostG0VerifierError as exc:
        error_report = VerificationReport(
            mode=mode,
            passed=False,
            status="REJECTED_FAIL_CLOSED",
            corpus_path=corpus_path.as_posix(),
            corpus_sha256="",
            contracts_verified=(),
            schema_sha256={},
            fixture_catalog=(),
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
        print(f"[{report.status}] {CORPUS_ID} (mode={report.mode})")
        for violation in report.violations:
            print(f"  - [{violation.code}] {violation.message}")

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
