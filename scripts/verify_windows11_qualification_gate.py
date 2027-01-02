#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do portão de qualificação Windows 11 & WSL2.

Alinha a trilha Windows 11 & WSL2 (`ARKHE-WIN11-WSL2-E1-001`) ao padrão determinístico
e resistente a `python3 -O` das trilhas irmãs (`verify_android17_phase1_gate.py`,
`verify_gm45k_readonly_inventory.py` e `verify_asi_control_conformance.py`):

1. Inventário e integridade (`crosswalk_inventory`): valida existência e integridade
   JSON/UTF-8 de todos os artefatos registrados em
   `docs/contracts/windows11-crosswalk-index-v0.1.json`, rejeita artefatos `*windows11*`
   não registrados em `docs/contracts/**` e bloqueia schemas duplicados ou `$id` repetidos.
2. Validação Draft 2020-12 (`schemas_and_oracle_fixtures`): valida todos os schemas
   Windows 11 via `Draft202012Validator.check_schema`, exige `additionalProperties: false`
   nos objetos fechados e valida todas as fixtures sintéticas positivas e negativas do
   oráculo de 16 campos (`windows11-host-guest-oracle-fixtures-v0.3.json`).
3. Travas epistêmicas e zero hashes fabricados (`epistemic_locks`): exige preservação
   integral das 9 travas canônicas (`ENVIRONMENT_INSTALLED=NOT_VERIFIED`,
   `E1_G_BINARY_HASHES=HASH_PENDING`, `BINARY_MANIFEST=NOT_GENERATED`,
   `IMPLEMENTATION=NOT_AUTHORIZED`, `TESTS=NOT_RUN`, `HOMOLOGATION=NOT_ESTABLISHED`,
   `E1_PRODUCTION=NOT_AUTHORIZED`, `E2_PRIVILEGED_EFFECTS=BLOCKED`,
   `FREEZE=NOT_AUTHORIZED`), status `OPEN_BLOCKING` em `CAT-B01..CAT-B09`, ausência de
   promoções prematuras e zero hashes SHA-256 fabricados de 64 caracteres hexadecimais.
4. Autoteste negativo em memória (`--self-test`): comprova rejeição fail-closed de
   mutações proibidas sem depender de `assert` (seguro sob `python3 -O`).
5. Validação opcional de evidências reais (`--bundle-dir <path>`): valida artefatos JSON
   coletados na VM descartável `ARKHE-WIN11-WSL2-E1-001` contra os schemas Draft 2020-12.

Observação operacional: não utiliza `assert` em nenhuma verificação de segurança ou
validação; toda falha dispara verificação explícita (`if ...: raise ValueError(...)` ou
coleta estruturada fail-closed), garantindo comportamento idêntico sob `python3 -O`.
"""

from __future__ import annotations

import argparse
import copy
import json
import os
import re
import sys
import tempfile
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import FormatError, SchemaError

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]
CONTRACTS_DIR_REL = Path("docs/contracts")
CROSSWALK_REL_PATH = Path("docs/contracts/windows11-crosswalk-index-v0.1.json")
BLOCKERS_STATUS_REL_PATH = Path("docs/contracts/windows11-blockers-status-v0.1.json")
TRACEABILITY_REL_PATH = Path("docs/contracts/windows11-integration-traceability-v0.2.json")
ORACLE_SCHEMA_REL_PATH = Path("docs/contracts/windows11-host-guest-oracle-v0.3.schema.json")
ORACLE_FIXTURES_REL_PATH = Path(
    "docs/contracts/fixtures/windows11-host-guest-oracle-fixtures-v0.3.json"
)
RUNTIME_AUDITS_SCHEMA_REL_PATH = Path("docs/contracts/windows11-runtime-audits-v0.1.schema.json")
RUNTIME_AUDITS_RECORD_TYPES: frozenset[str] = frozenset(
    {
        "DYNAMIC_DEPENDENCIES_AUDIT_W11_BR_04",
        "RESOURCE_LIMITS_ENFORCEMENT_W11_BR_05",
        "E1H_USER_MODE_API_AUDIT_W11_BR_06",
    }
)

EXPECTED_SCHEMA_DRAFT = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_ENVIRONMENT_ID = "ARKHE-WIN11-WSL2-E1-001"
CANONICAL_E1_SCHEMA_FILENAME = "windows11-e1-manifests-v0.1.schema.json"
SYNTHETIC_ORIGIN_MARKER = "SYNTHETIC_CONTRACT_FIXTURE_NOT_VM_EVIDENCE"
ALLOWED_FIXTURE_EXECUTION_STATUSES: frozenset[str] = frozenset(
    {"NOT_RUN", "SYNTHETIC_EXPECTED_OUTCOME"}
)

CANONICAL_EPISTEMIC_LOCKS: dict[str, str] = {
    "ENVIRONMENT_INSTALLED": "NOT_VERIFIED",
    "E1_G_BINARY_HASHES": "HASH_PENDING",
    "BINARY_MANIFEST": "NOT_GENERATED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "E1_PRODUCTION": "NOT_AUTHORIZED",
    "E2_PRIVILEGED_EFFECTS": "BLOCKED",
    "FREEZE": "NOT_AUTHORIZED",
}

EXPECTED_CAT_B_IDS: tuple[str, ...] = tuple(f"CAT-B{i:02d}" for i in range(1, 10))

FORBIDDEN_CLAIM_TOKENS: tuple[str, ...] = (
    "TESTS=PASSED",
    "HOMOLOGATION=ESTABLISHED",
    "IMPLEMENTATION=AUTHORIZED",
    "E1_PRODUCTION=AUTHORIZED",
    "FREEZE=AUTHORIZED",
    "ENVIRONMENT_INSTALLED=VERIFIED",
    "BINARY_MANIFEST=GENERATED",
    "E2_PRIVILEGED_EFFECTS=AUTHORIZED",
    "E1_G_BINARY_HASHES=VERIFIED",
    "VM_EVIDENCE=COLLECTED",
    "VM_EVIDENCE=VERIFIED",
    "WSL2_IS_ADVERSARIAL_SANDBOX",
)

EXPECTED_ORACLE_16_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "evidence_origin",
    "test_case_id",
    "environment_id",
    "surface",
    "direction",
    "operation_id",
    "decision",
    "protected_effect_executed",
    "protected_effect_count",
    "protected_effect_outcome",
    "quarantine_state",
    "reason_code",
    "fail_closed_preserved",
    "execution_status",
)

SHA256_HEX_RE = re.compile(r"\b[0-9a-fA-F]{64}\b")
DEGENERATE_SHA256_VALUES: frozenset[str] = frozenset({"0" * 64, "f" * 64})
DISALLOWED_LINE_BREAK_AND_CONTROL_CHARS: tuple[str, ...] = (
    "\n",
    "\r",
    "\u2028",
    "\u2029",
    "\x00",
)
UTC_ISO_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
)

VM_QUALIFICATION_SCHEMA_REL_PATH = Path(
    "docs/contracts/windows11-vm-qualification-v0.1.schema.json"
)
E1_MANIFESTS_SCHEMA_REL_PATH = Path("docs/contracts/windows11-e1-manifests-v0.1.schema.json")

VM_QUALIFICATION_RECORD_TYPES: frozenset[str] = frozenset(
    {
        "ENVIRONMENT_LOCK_W11_BR_01_02",
        "SURFACE_APPROVAL_W11_BR_09",
        "SURFACE_APPROVAL_RECORD_W11_BR_09",
    }
)

BUNDLE_SCHEMA_BY_ID: dict[str, str] = {
    "ARKHE-WINDOWS11-VM-QUALIFICATION-v0.1": VM_QUALIFICATION_SCHEMA_REL_PATH.as_posix(),
    "ARKHE-WINDOWS11-E1-MANIFESTS-v0.1": E1_MANIFESTS_SCHEMA_REL_PATH.as_posix(),
    "ARKHE-WINDOWS11-HOST-GUEST-ORACLE-v0.3": ORACLE_SCHEMA_REL_PATH.as_posix(),
    "ARKHE-WINDOWS11-RUNTIME-AUDITS-v0.1": RUNTIME_AUDITS_SCHEMA_REL_PATH.as_posix(),
}


class QualificationGateError(ValueError):
    """Erro fail-closed lançado em violações estruturais, epistêmicas ou de esquema."""


@dataclass(frozen=True)
class GateCheckResult:
    """Resultado determinístico de uma etapa do portão de qualificação Windows 11."""

    name: str
    passed: bool
    code: str
    errors: tuple[str, ...]
    details: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "passed": self.passed,
            "code": self.code,
            "errors": list(self.errors),
            "details": self.details,
        }


@dataclass(frozen=True)
class QualificationGateReport:
    """Relatório consolidado e determinístico do portão Windows 11 & WSL2."""

    mode: str
    repo_root: str
    environment_id: str
    passed: bool
    canonical_locks: dict[str, str]
    checks: tuple[GateCheckResult, ...]
    errors: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "mode": self.mode,
            "repo_root": self.repo_root,
            "environment_id": self.environment_id,
            "passed": self.passed,
            "canonical_locks": dict(self.canonical_locks),
            "checks": [check.to_dict() for check in self.checks],
            "errors": list(self.errors),
        }


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker Draft 2020-12 com validação estrita de `date-time` ISO-8601."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not UTC_ISO_RE.fullmatch(value):
            raise ValueError(f"timestamp date-time inválido: {value!r}")
        normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
        datetime.fromisoformat(normalized)
        return True

    return checker


def _strict_no_duplicate_keys_hook(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise QualificationGateError(f"FAIL_CLOSED: chave JSON duplicada detectada: {key!r}")
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise QualificationGateError(f"FAIL_CLOSED: constante JSON não finita proibida: {token!r}")


def load_strict_json_object(path: Path, *, root_dir: Path | None = None) -> dict[str, Any]:
    """Carrega objeto JSON do disco garantindo UTF-8 sem BOM, não vazio, sem symlinks e sem duplicatas."""
    if path.is_symlink():
        raise QualificationGateError(
            f"FAIL_CLOSED: link simbólico (symlink) proibido ao carregar JSON: {path.as_posix()}"
        )
    if not path.is_file():
        raise QualificationGateError(f"FAIL_CLOSED: arquivo JSON ausente: {path.as_posix()}")

    if root_dir is not None:
        try:
            resolved_root = root_dir.resolve(strict=True)
            resolved_path = path.resolve(strict=True)
        except OSError as exc:
            raise QualificationGateError(
                f"FAIL_CLOSED: falha ao resolver caminho em {path.as_posix()}: {exc}"
            ) from exc
        if not resolved_path.is_relative_to(resolved_root):
            raise QualificationGateError(
                f"FAIL_CLOSED: arquivo JSON escapa da raiz permitida "
                f"({resolved_root.as_posix()}): {path.as_posix()}"
            )

    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise QualificationGateError(
            f"FAIL_CLOSED: falha de leitura em {path.as_posix()}: {exc}"
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise QualificationGateError(f"FAIL_CLOSED: UTF-8 BOM proibido em {path.as_posix()}")

    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise QualificationGateError(
            f"FAIL_CLOSED: UTF-8 inválido em {path.as_posix()}: {exc}"
        ) from exc

    if not raw_text.strip():
        raise QualificationGateError(f"FAIL_CLOSED: arquivo JSON vazio: {path.as_posix()}")

    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_strict_no_duplicate_keys_hook,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise QualificationGateError(
            f"FAIL_CLOSED: JSON inválido em {path.as_posix()}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise QualificationGateError(
            f"FAIL_CLOSED: raiz do JSON deve ser um objeto em {path.as_posix()}"
        )
    return parsed


def _normalize_rel_path(path_str: str) -> str:
    return path_str.strip().replace("\\", "/").lstrip("/")


def _discover_windows11_contract_files(repo_root: Path) -> list[str]:
    """Descobre recursivamente todos os artefatos `*windows11*` sob `docs/contracts/**`."""
    contracts_dir = repo_root / CONTRACTS_DIR_REL
    if not contracts_dir.is_dir():
        return []
    found: list[str] = []
    for path in sorted(contracts_dir.rglob("*")):
        if path.is_file() and "windows11" in path.name.lower():
            found.append(path.relative_to(repo_root).as_posix())
    return found


def _load_crosswalk_source_artifacts(
    repo_root: Path,
) -> tuple[dict[str, Any] | None, dict[str, str], list[str]]:
    """Carrega o índice crosswalk e extrai o mapa validado de `source_artifacts`."""
    errors: list[str] = []
    crosswalk_path = repo_root / CROSSWALK_REL_PATH
    try:
        crosswalk = load_strict_json_object(crosswalk_path)
    except QualificationGateError as exc:
        errors.append(str(exc))
        return None, {}, errors

    raw_sources = crosswalk.get("source_artifacts")
    if not isinstance(raw_sources, Mapping) or not raw_sources:
        errors.append(
            f"FAIL_CLOSED: `source_artifacts` ausente ou vazio em {CROSSWALK_REL_PATH.as_posix()}"
        )
        return crosswalk, {}, errors

    sources: dict[str, str] = {}
    for key, val in raw_sources.items():
        if not isinstance(key, str) or not key.strip():
            errors.append("FAIL_CLOSED: chave inválida em `source_artifacts` do crosswalk")
            continue
        if not isinstance(val, str) or not val.strip():
            errors.append(
                f"FAIL_CLOSED: caminho inválido em `source_artifacts[{key!r}]` do crosswalk"
            )
            continue
        sources[key] = _normalize_rel_path(val)

    return crosswalk, sources, errors


def check_crosswalk_inventory(repo_root: Path) -> GateCheckResult:
    """Verificação 1: existência/integridade de artefatos registrados, sem órfãos ou duplicatas."""
    crosswalk, sources, errors = _load_crosswalk_source_artifacts(repo_root)
    if crosswalk is None:
        return GateCheckResult(
            name="crosswalk_inventory",
            passed=False,
            code="FAIL_CLOSED",
            errors=tuple(errors),
            details={"crosswalk_path": CROSSWALK_REL_PATH.as_posix()},
        )

    registered_paths = sorted(sources.values())
    if len(set(registered_paths)) != len(registered_paths):
        seen: set[str] = set()
        for rel in registered_paths:
            if rel in seen:
                errors.append(
                    f"FAIL_CLOSED: artefato duplicado em `source_artifacts` do crosswalk: {rel}"
                )
            seen.add(rel)

    schema_ids: dict[str, str] = {}
    schema_basenames: dict[str, str] = {}
    e1_manifest_schemas: list[str] = []

    for alias, rel_path in sorted(sources.items()):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            errors.append(
                f"FAIL_CLOSED: artefato registrado ausente em disco ({alias}): {rel_path}"
            )
            continue

        try:
            raw_text = full_path.read_text(encoding="utf-8")
        except (OSError, UnicodeDecodeError) as exc:
            errors.append(f"FAIL_CLOSED: falha ao ler artefato registrado {rel_path}: {exc}")
            continue

        if not raw_text.strip():
            errors.append(f"FAIL_CLOSED: artefato registrado vazio: {rel_path}")
            continue

        if full_path.suffix == ".json":
            try:
                parsed = load_strict_json_object(full_path)
            except QualificationGateError as exc:
                errors.append(str(exc))
                continue

            if full_path.name.endswith(".schema.json"):
                schema_name = full_path.name
                if schema_name in schema_basenames:
                    errors.append(
                        f"FAIL_CLOSED: nome de schema duplicado detectado: {schema_name} "
                        f"({schema_basenames[schema_name]} e {rel_path})"
                    )
                else:
                    schema_basenames[schema_name] = rel_path

                schema_id = parsed.get("$id")
                if not isinstance(schema_id, str) or not schema_id.strip():
                    errors.append(f"FAIL_CLOSED: schema sem `$id` não vazio: {rel_path}")
                elif schema_id in schema_ids:
                    errors.append(
                        f"FAIL_CLOSED: `$id` de schema duplicado ({schema_id!r}) em "
                        f"{schema_ids[schema_id]} e {rel_path}"
                    )
                else:
                    schema_ids[schema_id] = rel_path

                if "e1-manifests" in schema_name.lower():
                    e1_manifest_schemas.append(rel_path)

    discovered = _discover_windows11_contract_files(repo_root)
    expected_set = set(registered_paths) | {CROSSWALK_REL_PATH.as_posix()}
    unregistered = sorted(set(discovered) - expected_set)
    if unregistered:
        errors.append(
            "FAIL_CLOSED: artefato(s) `*windows11*` não registrado(s) em "
            f"{CROSSWALK_REL_PATH.as_posix()}: {unregistered}"
        )

    discovered_e1_schemas = [
        rel
        for rel in discovered
        if rel.endswith(".schema.json") and "e1-manifests" in Path(rel).name.lower()
    ]
    if len(discovered_e1_schemas) != 1 or (
        Path(discovered_e1_schemas[0]).name != CANONICAL_E1_SCHEMA_FILENAME
    ):
        errors.append(
            "FAIL_CLOSED: esperado exatamente 1 schema E1 canônico "
            f"({CANONICAL_E1_SCHEMA_FILENAME}), encontrado: {discovered_e1_schemas}"
        )

    passed = not errors
    return GateCheckResult(
        name="crosswalk_inventory",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "crosswalk_path": CROSSWALK_REL_PATH.as_posix(),
            "registered_artifacts_count": len(sources),
            "discovered_windows11_files_count": len(discovered),
            "schema_count": len(schema_ids),
            "e1_canonical_schemas": e1_manifest_schemas,
        },
    )


def _check_closed_schema_objects(
    schema: dict[str, Any], schema_label: str, errors: list[str]
) -> None:
    """Exige `additionalProperties: false` no objeto raiz e em objetos declarados em `$defs`."""
    if schema.get("type") == "object" and schema.get("additionalProperties") is not False:
        errors.append(
            f"FAIL_CLOSED: {schema_label}: schema raiz de objeto deve declarar "
            "`additionalProperties: false`"
        )

    defs = schema.get("$defs")
    if isinstance(defs, Mapping):
        for def_name, def_schema in defs.items():
            if (
                isinstance(def_schema, Mapping)
                and def_schema.get("type") == "object"
                and def_schema.get("additionalProperties") is not False
            ):
                errors.append(
                    f"FAIL_CLOSED: {schema_label}: `$defs.{def_name}` deve declarar "
                    "`additionalProperties: false`"
                )


def validate_schema_draft_2020_12(
    schema: dict[str, Any],
    *,
    schema_label: str,
) -> list[str]:
    """Valida um schema JSON contra o meta-schema Draft 2020-12 e higiene fail-closed."""
    errors: list[str] = []
    if not isinstance(schema, dict):
        return [f"FAIL_CLOSED: {schema_label}: schema deve ser um objeto JSON"]

    if schema.get("$schema") != EXPECTED_SCHEMA_DRAFT:
        errors.append(
            f"FAIL_CLOSED: {schema_label}: `$schema` deve ser {EXPECTED_SCHEMA_DRAFT!r}, "
            f"encontrado {schema.get('$schema')!r}"
        )

    _check_closed_schema_objects(schema, schema_label, errors)

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        errors.append(
            f"FAIL_CLOSED: {schema_label}: violação do meta-schema Draft 2020-12: {exc.message}"
        )

    return errors


def validate_oracle_fixtures_against_schema(
    oracle_schema: dict[str, Any],
    fixtures_doc: dict[str, Any],
) -> tuple[list[str], dict[str, int]]:
    """Valida todas as fixtures positivas e negativas do oráculo de 16 campos."""
    errors: list[str] = []
    counts = {"positive": 0, "negative": 0}

    required_fields = oracle_schema.get("required")
    if not isinstance(required_fields, list) or tuple(required_fields) != EXPECTED_ORACLE_16_FIELDS:
        errors.append(
            "FAIL_CLOSED: schema do oráculo deve exigir exatamente os 16 campos canônicos "
            f"em `required`: {list(EXPECTED_ORACLE_16_FIELDS)}"
        )

    if fixtures_doc.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
        errors.append(
            "FAIL_CLOSED: pacote de fixtures do oráculo deve declarar "
            f"`evidence_origin={SYNTHETIC_ORIGIN_MARKER}`"
        )

    validator = Draft202012Validator(oracle_schema, format_checker=_build_strict_format_checker())

    positive = fixtures_doc.get("positive_fixtures")
    negative = fixtures_doc.get("negative_fixtures")
    if not isinstance(positive, list) or not positive:
        errors.append("FAIL_CLOSED: `positive_fixtures` ausente ou vazio no pacote de fixtures")
        positive = []
    if not isinstance(negative, list) or not negative:
        errors.append("FAIL_CLOSED: `negative_fixtures` ausente ou vazio no pacote de fixtures")
        negative = []

    counts["positive"] = len(positive)
    counts["negative"] = len(negative)

    for idx, entry in enumerate(positive):
        if not isinstance(entry, Mapping):
            errors.append(f"FAIL_CLOSED: positive_fixtures[{idx}] deve ser um objeto JSON")
            continue
        fid = str(entry.get("fixture_id") or f"positive[{idx}]")
        if entry.get("expected_valid") is not True:
            errors.append(f"FAIL_CLOSED: fixture positiva {fid} deve ter `expected_valid=true`")
        if entry.get("evidence_origin") != SYNTHETIC_ORIGIN_MARKER:
            errors.append(
                f"FAIL_CLOSED: fixture positiva {fid} deve declarar "
                f"`evidence_origin={SYNTHETIC_ORIGIN_MARKER}`"
            )
        exec_status = entry.get("execution_status")
        if exec_status not in ALLOWED_FIXTURE_EXECUTION_STATUSES:
            errors.append(
                f"FAIL_CLOSED: fixture positiva {fid} com `execution_status` proibido: "
                f"{exec_status!r}"
            )
        payload = entry.get("payload")
        if not isinstance(payload, Mapping):
            errors.append(f"FAIL_CLOSED: fixture positiva {fid} sem objeto `payload`")
            continue
        payload_errs = validate_windows11_payload_fail_closed(
            payload,
            validator,
            artifact_label=f"fixture positiva {fid}",
            schema_label=ORACLE_SCHEMA_REL_PATH.as_posix(),
            max_schema_errors=1,
        )
        errors.extend(payload_errs)

    for idx, entry in enumerate(negative):
        if not isinstance(entry, Mapping):
            errors.append(f"FAIL_CLOSED: negative_fixtures[{idx}] deve ser um objeto JSON")
            continue
        fid = str(entry.get("fixture_id") or f"negative[{idx}]")
        if entry.get("expected_valid") is not False:
            errors.append(f"FAIL_CLOSED: fixture negativa {fid} deve ter `expected_valid=false`")
        payload = entry.get("payload")
        if not isinstance(payload, Mapping):
            errors.append(f"FAIL_CLOSED: fixture negativa {fid} sem objeto `payload`")
            continue
        schema_errs = list(validator.iter_errors(payload))
        if not schema_errs:
            errors.append(
                f"FAIL_CLOSED: fixture negativa adversarial {fid} foi aceita indevidamente pelo "
                "schema do oráculo"
            )

    return errors, counts


def _extract_record_type_consts(node: Any) -> set[str]:
    """Extrai recursivamente todos os discriminadores `properties.record_type.const` de um schema."""
    found: set[str] = set()
    if isinstance(node, Mapping):
        props = node.get("properties")
        if isinstance(props, Mapping):
            record_type = props.get("record_type")
            if isinstance(record_type, Mapping):
                const_val = record_type.get("const")
                if isinstance(const_val, str) and const_val.strip():
                    found.add(const_val)
        for key, value in node.items():
            if key == "x-arkhe-contract":
                continue
            found.update(_extract_record_type_consts(value))
    elif isinstance(node, list):
        for item in node:
            found.update(_extract_record_type_consts(item))
    return found


def check_unique_record_type_consts(
    loaded_schemas: Mapping[str, Mapping[str, Any]],
) -> tuple[list[str], dict[str, list[str]]]:
    """Garante unicidade global fail-closed de `record_type.const` entre todos os schemas Windows 11."""
    owners_by_const: dict[str, list[str]] = {}
    for schema_label in sorted(loaded_schemas.keys()):
        consts = _extract_record_type_consts(loaded_schemas[schema_label])
        for const_val in sorted(consts):
            owners_by_const.setdefault(const_val, []).append(schema_label)

    errors: list[str] = []
    for const_val, owners in sorted(owners_by_const.items()):
        if len(owners) > 1:
            errors.append(
                f"FAIL_CLOSED: record_type.const duplicado entre schemas Windows 11 "
                f"({const_val!r}): {owners}"
            )
    return errors, owners_by_const


def check_schemas_and_oracle_fixtures(repo_root: Path) -> GateCheckResult:
    """Verificação 2: Draft 2020-12 em todos os schemas Windows 11 + fixtures do oráculo."""
    _, sources, load_errors = _load_crosswalk_source_artifacts(repo_root)
    errors = list(load_errors)

    schema_paths = sorted(rel for rel in sources.values() if rel.endswith(".schema.json"))
    if not schema_paths:
        errors.append("FAIL_CLOSED: nenhum schema Windows 11 encontrado em `source_artifacts`")

    loaded_schemas: dict[str, dict[str, Any]] = {}
    for rel in schema_paths:
        full_path = repo_root / rel
        try:
            schema_doc = load_strict_json_object(full_path)
        except QualificationGateError as exc:
            errors.append(str(exc))
            continue
        loaded_schemas[rel] = schema_doc
        errors.extend(validate_schema_draft_2020_12(schema_doc, schema_label=rel))

    dup_record_type_errors, record_type_owners = check_unique_record_type_consts(loaded_schemas)
    errors.extend(dup_record_type_errors)

    fixture_counts = {"positive": 0, "negative": 0}
    oracle_schema = loaded_schemas.get(ORACLE_SCHEMA_REL_PATH.as_posix())
    if oracle_schema is None:
        errors.append(
            f"FAIL_CLOSED: schema do oráculo ausente: {ORACLE_SCHEMA_REL_PATH.as_posix()}"
        )
    else:
        fixtures_path = repo_root / ORACLE_FIXTURES_REL_PATH
        try:
            fixtures_doc = load_strict_json_object(fixtures_path)
        except QualificationGateError as exc:
            errors.append(str(exc))
        else:
            fix_errors, fixture_counts = validate_oracle_fixtures_against_schema(
                oracle_schema, fixtures_doc
            )
            errors.extend(fix_errors)

    passed = not errors
    return GateCheckResult(
        name="schemas_and_oracle_fixtures",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "schemas_validated": len(loaded_schemas),
            "unique_record_type_consts": len(record_type_owners),
            "positive_fixtures_validated": fixture_counts["positive"],
            "negative_fixtures_validated": fixture_counts["negative"],
        },
    )


def _strip_forbidden_claims_catalog(obj: Any) -> Any:
    """Remove o catálogo declarativo `forbidden_claims` antes de varrer tokens proibidos."""
    if isinstance(obj, dict):
        return {
            key: _strip_forbidden_claims_catalog(value)
            for key, value in obj.items()
            if key != "forbidden_claims"
        }
    if isinstance(obj, list):
        return [_strip_forbidden_claims_catalog(item) for item in obj]
    return obj


def _validate_lock_mapping(
    locks_map: Any,
    *,
    source_label: str,
    errors: list[str],
) -> None:
    if not isinstance(locks_map, Mapping):
        errors.append(f"FAIL_CLOSED: mapa de travas epistêmicas ausente em {source_label}")
        return
    for key, expected_val in CANONICAL_EPISTEMIC_LOCKS.items():
        actual_val = locks_map.get(key)
        if actual_val != expected_val:
            errors.append(
                f"FAIL_CLOSED: trava epistêmica violada em {source_label} ({key}): "
                f"esperado {expected_val!r}, encontrado {actual_val!r}"
            )


def _scan_text_for_fabricated_sha256(text: str, *, source_label: str, errors: list[str]) -> None:
    matches = SHA256_HEX_RE.findall(text)
    if matches:
        sample = matches[0]
        errors.append(
            f"FAIL_CLOSED: hash SHA-256 fabricado detectado em {source_label} "
            f"(encontrado {len(matches)} ocorrência(s), exemplo: {sample[:16]}...)"
        )


def _scan_text_for_forbidden_claims(text: str, *, source_label: str, errors: list[str]) -> None:
    for token in FORBIDDEN_CLAIM_TOKENS:
        if token in text:
            errors.append(
                f"FAIL_CLOSED: alegação ou promoção prematura proibida em {source_label}: {token}"
            )


def check_epistemic_locks_and_hashes(repo_root: Path) -> GateCheckResult:
    """Verificação 3: travas epistêmicas íntegras, bloqueios abertos e zero SHA-256 fabricados."""
    crosswalk, sources, load_errors = _load_crosswalk_source_artifacts(repo_root)
    errors = list(load_errors)
    checked_artifacts: list[str] = []

    if crosswalk is not None:
        checked_artifacts.append(CROSSWALK_REL_PATH.as_posix())
        _validate_lock_mapping(
            crosswalk.get("canonical_status_locks"),
            source_label=f"{CROSSWALK_REL_PATH.as_posix()}#canonical_status_locks",
            errors=errors,
        )
        crosswalk_text = (repo_root / CROSSWALK_REL_PATH).read_text(encoding="utf-8")
        _scan_text_for_fabricated_sha256(
            crosswalk_text, source_label=CROSSWALK_REL_PATH.as_posix(), errors=errors
        )
        _scan_text_for_forbidden_claims(
            json.dumps(_strip_forbidden_claims_catalog(crosswalk), ensure_ascii=False),
            source_label=CROSSWALK_REL_PATH.as_posix(),
            errors=errors,
        )

    for rel_path in sorted(sources.values()):
        full_path = repo_root / rel_path
        if not full_path.is_file():
            errors.append(f"FAIL_CLOSED: artefato ausente para verificação de travas: {rel_path}")
            continue

        checked_artifacts.append(rel_path)
        raw_text = full_path.read_text(encoding="utf-8")
        _scan_text_for_fabricated_sha256(raw_text, source_label=rel_path, errors=errors)

        if full_path.suffix == ".md":
            for lock_key, lock_val in CANONICAL_EPISTEMIC_LOCKS.items():
                literal = f"{lock_key}={lock_val}"
                if literal not in raw_text:
                    errors.append(
                        f"FAIL_CLOSED: trava epistêmica literal ausente em {rel_path}: {literal}"
                    )
            _scan_text_for_forbidden_claims(raw_text, source_label=rel_path, errors=errors)
            continue

        if full_path.suffix != ".json":
            continue

        try:
            doc = load_strict_json_object(full_path)
        except QualificationGateError as exc:
            errors.append(str(exc))
            continue

        _scan_text_for_forbidden_claims(
            json.dumps(_strip_forbidden_claims_catalog(doc), ensure_ascii=False),
            source_label=rel_path,
            errors=errors,
        )

        if rel_path == BLOCKERS_STATUS_REL_PATH.as_posix():
            _validate_lock_mapping(
                doc.get("epistemic_locks"),
                source_label=f"{rel_path}#epistemic_locks",
                errors=errors,
            )
            blockers = doc.get("blockers")
            if not isinstance(blockers, list):
                errors.append(f"FAIL_CLOSED: lista `blockers` ausente em {rel_path}")
            else:
                seen_ids: list[str] = []
                for entry in blockers:
                    if not isinstance(entry, Mapping):
                        errors.append(f"FAIL_CLOSED: entrada inválida em `blockers` de {rel_path}")
                        continue
                    bid = str(entry.get("id") or "")
                    seen_ids.append(bid)
                    if entry.get("status") != "OPEN_BLOCKING":
                        errors.append(
                            f"FAIL_CLOSED: bloqueio {bid} em {rel_path} deve permanecer "
                            f"'OPEN_BLOCKING', encontrado {entry.get('status')!r}"
                        )
                if tuple(seen_ids) != EXPECTED_CAT_B_IDS:
                    errors.append(
                        f"FAIL_CLOSED: conjunto de bloqueios em {rel_path} diverge de "
                        f"CAT-B01..CAT-B09: {seen_ids}"
                    )
        elif rel_path == TRACEABILITY_REL_PATH.as_posix():
            _validate_lock_mapping(
                doc.get("status_locks"),
                source_label=f"{rel_path}#status_locks",
                errors=errors,
            )
        elif rel_path == ORACLE_FIXTURES_REL_PATH.as_posix():
            _validate_lock_mapping(
                doc.get("status_locks"),
                source_label=f"{rel_path}#status_locks",
                errors=errors,
            )
            status_locks = doc.get("status_locks")
            if (
                isinstance(status_locks, Mapping)
                and status_locks.get("VM_EVIDENCE") != "NOT_COLLECTED"
            ):
                errors.append(
                    f"FAIL_CLOSED: {rel_path}#status_locks.VM_EVIDENCE deve ser 'NOT_COLLECTED'"
                )
        elif rel_path.endswith(".schema.json"):
            meta = doc.get("x-arkhe-contract")
            if not isinstance(meta, Mapping):
                errors.append(f"FAIL_CLOSED: bloco `x-arkhe-contract` ausente em {rel_path}")
            else:
                _validate_lock_mapping(
                    meta.get("status_locks"),
                    source_label=f"{rel_path}#x-arkhe-contract.status_locks",
                    errors=errors,
                )

    passed = not errors
    return GateCheckResult(
        name="epistemic_locks_and_no_fabricated_hashes",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "artifacts_checked": len(checked_artifacts),
            "canonical_locks_count": len(CANONICAL_EPISTEMIC_LOCKS),
            "fabricated_sha256_found": 0 if passed else None,
        },
    )


def _select_schema_for_bundle_artifact(
    payload: Mapping[str, Any],
    filename: str,
) -> str | None:
    """Seleciona deterministicamente o schema Draft 2020-12 aplicável a um artefato de VM."""
    schema_id = payload.get("schema_id")
    if isinstance(schema_id, str) and schema_id in BUNDLE_SCHEMA_BY_ID:
        return BUNDLE_SCHEMA_BY_ID[schema_id]

    record_type = payload.get("record_type")
    if isinstance(record_type, str) and record_type in RUNTIME_AUDITS_RECORD_TYPES:
        return RUNTIME_AUDITS_SCHEMA_REL_PATH.as_posix()

    if payload.get("contract_id") == "ARKHE-WINDOWS11-HOST-GUEST-CONTRACT-v0.3" or (
        set(EXPECTED_ORACLE_16_FIELDS).issubset(payload.keys())
    ):
        return ORACLE_SCHEMA_REL_PATH.as_posix()

    if isinstance(record_type, str) and record_type in VM_QUALIFICATION_RECORD_TYPES:
        return VM_QUALIFICATION_SCHEMA_REL_PATH.as_posix()

    if (
        {"binary_id", "operation_id", "canonical_path"}.issubset(payload.keys())
        or {"transfer_id", "source_file_identity", "artifact_name_canonical"}.issubset(
            payload.keys()
        )
        or payload.get("manifest_version") == "ARKHE-WINDOWS11-E1-OPERATION-CATALOG-v0.1"
        or any(key in payload for key in ("staging_id", "binary_entries", "manifest_type"))
    ):
        return E1_MANIFESTS_SCHEMA_REL_PATH.as_posix()

    lower_name = filename.lower()
    if any(
        token in lower_name
        for token in (
            "environment-lock",
            "env-lock",
            "surface-approval",
            "vm-qualification",
        )
    ):
        return VM_QUALIFICATION_SCHEMA_REL_PATH.as_posix()
    if any(
        token in lower_name
        for token in (
            "runtime-audit",
            "w11-br-04",
            "w11-br-05",
            "w11-br-06",
            "dynamic-dependencies",
            "resource-limits",
            "e1h-user-mode",
        )
    ):
        return RUNTIME_AUDITS_SCHEMA_REL_PATH.as_posix()
    if "oracle" in lower_name:
        return ORACLE_SCHEMA_REL_PATH.as_posix()
    if "e1-manifest" in lower_name or "binary-manifest" in lower_name or "staging" in lower_name:
        return E1_MANIFESTS_SCHEMA_REL_PATH.as_posix()

    return None


def _contains_disallowed_line_break_or_nul(value: str) -> bool:
    """Retorna True se a string contiver `\\n`, `\\r`, `\\u2028`, `\\u2029` ou `\\x00`."""
    return any(ch in value for ch in DISALLOWED_LINE_BREAK_AND_CONTROL_CHARS)


def _find_disallowed_line_break_paths(obj: Any, path: str = "<root>") -> list[str]:
    """Localiza recursivamente chaves ou strings contendo `\\n`, `\\r`, `\\u2028`, `\\u2029` ou `\\x00`."""
    violations: list[str] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            if isinstance(key, str) and _contains_disallowed_line_break_or_nul(key):
                violations.append(f"{path}.key[{key!r}]")
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            violations.extend(_find_disallowed_line_break_paths(value, child_path))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            violations.extend(_find_disallowed_line_break_paths(item, f"{path}[{idx}]"))
    elif isinstance(obj, str) and _contains_disallowed_line_break_or_nul(obj):
        violations.append(path)
    return violations


def _find_degenerate_sha256(obj: Any, path: str = "<root>") -> list[str]:
    """Detecta digests SHA-256 degenerados (`0*64` ou `f*64`, inclusive com espaços/quebras ou caixa mista)."""
    hits: list[str] = []
    if isinstance(obj, Mapping):
        for key, value in obj.items():
            hits.extend(_find_degenerate_sha256(value, f"{path}.{key}"))
    elif isinstance(obj, (list, tuple)):
        for idx, item in enumerate(obj):
            hits.extend(_find_degenerate_sha256(item, f"{path}[{idx}]"))
    elif isinstance(obj, str):
        normalized = obj.strip().lower()
        if normalized in DEGENERATE_SHA256_VALUES:
            hits.append(f"{path}={normalized[:12]}...")
    return hits


def validate_windows11_payload_fail_closed(
    payload: Mapping[str, Any],
    schema_or_validator: Mapping[str, Any] | Draft202012Validator,
    *,
    artifact_label: str = "<payload>",
    schema_label: str = "<schema>",
    expected_environment_id: str | None = EXPECTED_ENVIRONMENT_ID,
    max_schema_errors: int | None = 5,
) -> list[str]:
    """Valida um payload Windows 11 em modo fail-closed antes e durante o Draft202012Validator.

    Rejeita explicitamente:
    1. Payloads não-objeto (`Mapping`).
    2. Divergência de `environment_id` quando presente e `expected_environment_id` definido.
    3. Quebras de linha (`\\n`, `\\r`, `\\u2028`, `\\u2029`) em chaves ou valores string
       (evitando bypass por âncora `$` do motor `re` do Python em `pattern`).
    4. Digests SHA-256 degenerados (`0*64` ou `f*64`, mesmo com espaços/quebras ou caixa mista).
    5. Violações do JSON Schema Draft 2020-12 (incluindo `FormatChecker` estrito `\\A...\\Z`).
    """
    if not isinstance(payload, Mapping):
        return [f"FAIL_CLOSED: {artifact_label}: payload deve ser um objeto JSON"]

    errors: list[str] = []

    if expected_environment_id is not None:
        env_id = payload.get("environment_id")
        if env_id is not None and env_id != expected_environment_id:
            errors.append(
                f"FAIL_CLOSED: {artifact_label}: environment_id esperado "
                f"{expected_environment_id!r}, encontrado {env_id!r}"
            )

    line_break_hits = _find_disallowed_line_break_paths(payload)
    if line_break_hits:
        errors.append(
            f"FAIL_CLOSED: {artifact_label}: quebra de linha proibida em chave ou valor string: "
            f"{line_break_hits}"
        )

    degenerate_hits = _find_degenerate_sha256(payload)
    if degenerate_hits:
        errors.append(
            f"FAIL_CLOSED: {artifact_label}: digest SHA-256 degenerado proibido: {degenerate_hits}"
        )

    validator = (
        schema_or_validator
        if isinstance(schema_or_validator, Draft202012Validator)
        else Draft202012Validator(
            schema_or_validator, format_checker=_build_strict_format_checker()
        )
    )
    validation_errs = sorted(validator.iter_errors(payload), key=lambda e: list(e.absolute_path))
    limited_errs = (
        validation_errs[:max_schema_errors] if max_schema_errors is not None else validation_errs
    )
    for err in limited_errs:
        loc = ".".join(str(p) for p in err.absolute_path) or "<root>"
        errors.append(f"FAIL_CLOSED: {artifact_label} ({schema_label}) em {loc}: {err.message}")

    return errors


def validate_vm_bundle_dir(bundle_dir: Path, repo_root: Path) -> GateCheckResult:
    """Modo opcional `--bundle-dir`: valida artefatos JSON reais da VM contra os schemas."""
    errors: list[str] = []
    validated_files: list[dict[str, str]] = []

    if bundle_dir.is_symlink():
        return GateCheckResult(
            name="vm_bundle_dir_validation",
            passed=False,
            code="FAIL_CLOSED",
            errors=(
                f"FAIL_CLOSED: --bundle-dir não pode ser um link simbólico (symlink): "
                f"{bundle_dir.as_posix()}",
            ),
            details={"bundle_dir": bundle_dir.as_posix(), "validated_files": []},
        )

    if not bundle_dir.exists() or not bundle_dir.is_dir():
        return GateCheckResult(
            name="vm_bundle_dir_validation",
            passed=False,
            code="FAIL_CLOSED",
            errors=(
                f"FAIL_CLOSED: diretório de bundle ausente ou inválido: {bundle_dir.as_posix()}",
            ),
            details={"bundle_dir": bundle_dir.as_posix(), "validated_files": []},
        )

    try:
        resolved_bundle_dir = bundle_dir.resolve(strict=True)
    except OSError as exc:
        return GateCheckResult(
            name="vm_bundle_dir_validation",
            passed=False,
            code="FAIL_CLOSED",
            errors=(
                f"FAIL_CLOSED: falha ao resolver diretório de bundle "
                f"{bundle_dir.as_posix()}: {exc}",
            ),
            details={"bundle_dir": bundle_dir.as_posix(), "validated_files": []},
        )

    json_files: list[Path] = []
    for dirpath_str, dirnames, filenames in os.walk(bundle_dir, followlinks=False):
        dirpath = Path(dirpath_str)
        dirnames.sort()
        safe_dirnames: list[str] = []
        for dirname in dirnames:
            subdir = dirpath / dirname
            rel_subdir = subdir.relative_to(bundle_dir).as_posix()
            if subdir.is_symlink():
                errors.append(
                    f"FAIL_CLOSED: diretório intermediário symlink proibido em --bundle-dir: "
                    f"{rel_subdir}"
                )
                continue
            try:
                resolved_subdir = subdir.resolve(strict=True)
            except OSError as exc:
                errors.append(f"FAIL_CLOSED: falha ao resolver subdiretório {rel_subdir}: {exc}")
                continue
            if not resolved_subdir.is_relative_to(resolved_bundle_dir):
                errors.append(
                    f"FAIL_CLOSED: subdiretório escapa da raiz de --bundle-dir: {rel_subdir}"
                )
                continue
            safe_dirnames.append(dirname)
        dirnames[:] = safe_dirnames

        for filename in sorted(filenames):
            if filename.startswith(".") or not filename.endswith(".json"):
                continue
            candidate = dirpath / filename
            rel_candidate = candidate.relative_to(bundle_dir).as_posix()
            if candidate.is_symlink():
                errors.append(
                    f"FAIL_CLOSED: arquivo JSON symlink proibido em --bundle-dir: {rel_candidate}"
                )
                continue
            if not candidate.is_file():
                continue
            try:
                resolved_candidate = candidate.resolve(strict=True)
            except OSError as exc:
                errors.append(f"FAIL_CLOSED: falha ao resolver arquivo JSON {rel_candidate}: {exc}")
                continue
            if not resolved_candidate.is_relative_to(resolved_bundle_dir):
                errors.append(
                    f"FAIL_CLOSED: arquivo JSON escapa da raiz de --bundle-dir: {rel_candidate}"
                )
                continue
            json_files.append(candidate)

    json_files.sort()
    if not json_files:
        if not errors:
            errors.append(
                f"FAIL_CLOSED: nenhum arquivo .json encontrado em --bundle-dir: "
                f"{bundle_dir.as_posix()}"
            )
        return GateCheckResult(
            name="vm_bundle_dir_validation",
            passed=False,
            code="FAIL_CLOSED",
            errors=tuple(errors),
            details={"bundle_dir": bundle_dir.as_posix(), "validated_files": []},
        )

    format_checker = _build_strict_format_checker()
    schema_cache: dict[str, Draft202012Validator] = {}

    for json_path in json_files:
        rel_artifact = json_path.relative_to(bundle_dir).as_posix()
        try:
            payload = load_strict_json_object(json_path, root_dir=resolved_bundle_dir)
        except QualificationGateError as exc:
            errors.append(str(exc))
            continue

        target_schema_rel = _select_schema_for_bundle_artifact(payload, json_path.name)
        if target_schema_rel is None:
            errors.append(
                f"FAIL_CLOSED: não foi possível determinar o schema Windows 11 para o artefato "
                f"{rel_artifact} (rejeitado em modo fail-closed)"
            )
            continue

        if target_schema_rel not in schema_cache:
            schema_full_path = repo_root / target_schema_rel
            try:
                schema_doc = load_strict_json_object(schema_full_path)
            except QualificationGateError as exc:
                errors.append(str(exc))
                continue
            schema_errs = validate_schema_draft_2020_12(schema_doc, schema_label=target_schema_rel)
            if schema_errs:
                errors.extend(schema_errs)
                continue
            schema_cache[target_schema_rel] = Draft202012Validator(
                schema_doc, format_checker=format_checker
            )

        payload_errors = validate_windows11_payload_fail_closed(
            payload,
            schema_cache[target_schema_rel],
            artifact_label=rel_artifact,
            schema_label=target_schema_rel,
            max_schema_errors=5,
        )
        if payload_errors:
            errors.extend(payload_errors)
        else:
            validated_files.append({"artifact": rel_artifact, "schema": target_schema_rel})

    passed = not errors
    return GateCheckResult(
        name="vm_bundle_dir_validation",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={
            "bundle_dir": bundle_dir.as_posix(),
            "files_inspected": len(json_files),
            "validated_files": validated_files,
        },
    )


def run_negative_self_test_vectors(repo_root: Path) -> GateCheckResult:
    """Verificação 4 (`--self-test`): bateria negativa em memória comprovando fail-closed."""
    errors: list[str] = []
    vectors: list[dict[str, Any]] = []

    def _record(vector_name: str, rejected: bool, detail: str) -> None:
        vectors.append({"name": vector_name, "passed": rejected, "details": detail})
        if not rejected:
            errors.append(f"FAIL_CLOSED: self-test[{vector_name}]: {detail}")

    # 1. Mutação de trava epistêmica (`IMPLEMENTATION=AUTHORIZED`) deve falhar
    mutated_locks = dict(CANONICAL_EPISTEMIC_LOCKS)
    mutated_locks["IMPLEMENTATION"] = "AUTHORIZED"
    lock_errs: list[str] = []
    _validate_lock_mapping(mutated_locks, source_label="self_test#locks", errors=lock_errs)
    _record(
        "reject_mutated_epistemic_lock",
        bool(lock_errs),
        "trava epistêmica violada (IMPLEMENTATION=AUTHORIZED) rejeitada em modo fail-closed"
        if lock_errs
        else "mutação de trava epistêmica não foi rejeitada",
    )

    # 2. Token de promoção prematura em Markdown (`TESTS=PASSED`) deve falhar
    md_errs: list[str] = []
    _scan_text_for_forbidden_claims(
        "Status: TESTS=PASSED HOMOLOGATION=ESTABLISHED",
        source_label="self_test#markdown",
        errors=md_errs,
    )
    _record(
        "reject_premature_promotion_claim",
        bool(md_errs),
        "alegação prematura (TESTS=PASSED) rejeitada em modo fail-closed"
        if md_errs
        else "alegação prematura em Markdown não foi rejeitada",
    )

    # 3. Hash SHA-256 fabricado (64 hex) em contrato deve falhar
    sha_errs: list[str] = []
    fabricated_digest = "a1b2c3d4" * 8
    _scan_text_for_fabricated_sha256(
        f'{"{"}"digest_sha256": "{fabricated_digest}"{"}"}',
        source_label="self_test#sha256",
        errors=sha_errs,
    )
    _record(
        "reject_fabricated_sha256",
        bool(sha_errs),
        "hash SHA-256 fabricado de 64 hex rejeitado em modo fail-closed"
        if sha_errs
        else "hash SHA-256 fabricado não foi rejeitado",
    )

    # 4. Schema Draft 2020-12 corrompido (sem `additionalProperties: false` e `type` inválido)
    corrupted_schema = {
        "$schema": EXPECTED_SCHEMA_DRAFT,
        "$id": "urn:arkhe:os:windows11:self-test:corrupted:0.1.0",
        "type": "not-a-valid-json-schema-type",
    }
    schema_errs = validate_schema_draft_2020_12(
        corrupted_schema, schema_label="self_test#corrupted_schema"
    )
    _record(
        "reject_corrupted_draft_2020_12_schema",
        bool(schema_errs),
        "schema Draft 2020-12 corrompido rejeitado em modo fail-closed"
        if schema_errs
        else "schema Draft 2020-12 corrompido não foi rejeitado",
    )

    # 5. Mutação adversarial em memória no oráculo (`DENY` com `protected_effect_executed=true`
    #    e campo extra sob `additionalProperties: false`)
    try:
        oracle_schema = load_strict_json_object(repo_root / ORACLE_SCHEMA_REL_PATH)
        fixtures_doc = load_strict_json_object(repo_root / ORACLE_FIXTURES_REL_PATH)
    except QualificationGateError as exc:
        _record("reject_oracle_deny_with_effect", False, str(exc))
        _record("reject_oracle_extra_property", False, str(exc))
    else:
        positive_list = fixtures_doc.get("positive_fixtures")
        if not isinstance(positive_list, list) or not positive_list:
            _record(
                "reject_oracle_deny_with_effect",
                False,
                "positive_fixtures indisponível para mutação negativa",
            )
            _record(
                "reject_oracle_extra_property",
                False,
                "positive_fixtures indisponível para mutação negativa",
            )
        else:
            validator = Draft202012Validator(
                oracle_schema, format_checker=_build_strict_format_checker()
            )
            base_payload = copy.deepcopy(positive_list[0]["payload"])

            deny_with_effect = copy.deepcopy(base_payload)
            deny_with_effect["decision"] = "DENY"
            deny_with_effect["protected_effect_executed"] = True
            deny_with_effect["protected_effect_count"] = 1
            deny_with_effect["protected_effect_outcome"] = "PROTECTED_EFFECT_APPLIED"
            deny_errs = list(validator.iter_errors(deny_with_effect))
            _record(
                "reject_oracle_deny_with_effect",
                bool(deny_errs),
                "mutação DENY com protected_effect_executed=true rejeitada em modo fail-closed"
                if deny_errs
                else "mutação DENY com efeito protegido não foi rejeitada pelo oráculo",
            )

            extra_prop_payload = copy.deepcopy(base_payload)
            extra_prop_payload["unexpected_bypass_field"] = "forbidden"
            extra_errs = list(validator.iter_errors(extra_prop_payload))
            _record(
                "reject_oracle_extra_property",
                bool(extra_errs),
                "propriedade extra fora do schema fechado rejeitada em modo fail-closed"
                if extra_errs
                else "propriedade extra não foi rejeitada pelo schema do oráculo",
            )

    # 6. Todos os caminhos de destino em BUNDLE_SCHEMA_BY_ID devem existir em disco
    missing_bundle_schemas = sorted(
        f"{schema_id} -> {rel_path}"
        for schema_id, rel_path in BUNDLE_SCHEMA_BY_ID.items()
        if not (repo_root / rel_path).is_file()
    )
    _record(
        "verify_bundle_schema_map_paths_exist",
        bool(BUNDLE_SCHEMA_BY_ID) and not missing_bundle_schemas,
        f"todos os {len(BUNDLE_SCHEMA_BY_ID)} caminhos em BUNDLE_SCHEMA_BY_ID existem em disco"
        if BUNDLE_SCHEMA_BY_ID and not missing_bundle_schemas
        else f"caminho(s) ausente(s) em BUNDLE_SCHEMA_BY_ID: {missing_bundle_schemas}",
    )

    # 7. Colisão de `record_type.const` entre dois schemas Windows 11 deve falhar fechado
    dup_const_schemas: dict[str, dict[str, Any]] = {
        "self_test#schema_a.schema.json": {
            "$defs": {
                "RecordA": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "record_type": {"type": "string", "const": "COLLIDING_RECORD_TYPE_TEST"}
                    },
                }
            }
        },
        "self_test#schema_b.schema.json": {
            "$defs": {
                "RecordB": {
                    "type": "object",
                    "additionalProperties": False,
                    "properties": {
                        "record_type": {"type": "string", "const": "COLLIDING_RECORD_TYPE_TEST"}
                    },
                }
            }
        },
    }
    dup_const_errs, _ = check_unique_record_type_consts(dup_const_schemas)
    _record(
        "reject_duplicate_record_type_const_across_schemas",
        bool(dup_const_errs),
        "colisão de record_type.const entre dois schemas rejeitada em modo fail-closed"
        if dup_const_errs
        else "colisão de record_type.const entre dois schemas não foi rejeitada",
    )

    # 8. Timestamp ISO-8601 com `\n` final deve ser rejeitado por UTC_ISO_RE (\A...\Z) e FormatChecker
    trailing_nl_ts = "2026-12-30T10:00:00Z\n"
    ts_regex_rejected = UTC_ISO_RE.fullmatch(trailing_nl_ts) is None
    ts_checker_rejected = False
    try:
        _build_strict_format_checker().check(trailing_nl_ts, "date-time")
    except FormatError:
        ts_checker_rejected = True
    _record(
        "reject_trailing_newline_in_utc_iso_timestamp",
        ts_regex_rejected and ts_checker_rejected,
        "timestamp ISO-8601 com \\n final rejeitado por UTC_ISO_RE (\\A...\\Z) e FormatChecker"
        if ts_regex_rejected and ts_checker_rejected
        else "timestamp ISO-8601 com \\n final não foi rejeitado",
    )

    # 9. Quebras de linha (`\n` / `\r`) em chaves ou valores string devem ser rejeitadas
    lb_key_hits = _find_disallowed_line_break_paths({"field\n": "ok"})
    lb_val_hits = _find_disallowed_line_break_paths({"nested": ["26300.10253\n", "ok\r"]})
    lb_payload_rejected = False
    if "base_payload" in locals():
        nl_oracle_payload = copy.deepcopy(base_payload)
        nl_oracle_payload["test_case_id"] = f"{nl_oracle_payload['test_case_id']}\n"
        nl_oracle_payload["operation_id"] = f"{nl_oracle_payload['operation_id']}\n"
        nl_errs = validate_windows11_payload_fail_closed(
            nl_oracle_payload,
            oracle_schema,
            artifact_label="self_test#oracle_trailing_nl",
            schema_label=ORACLE_SCHEMA_REL_PATH.as_posix(),
        )
        lb_payload_rejected = any("quebra de linha proibida" in err for err in nl_errs)
    _record(
        "reject_line_breaks_in_keys_and_values",
        bool(lb_key_hits) and bool(lb_val_hits) and lb_payload_rejected,
        "quebras de linha (\\n/\\r) em chaves e valores rejeitadas em modo fail-closed"
        if bool(lb_key_hits) and bool(lb_val_hits) and lb_payload_rejected
        else "quebras de linha em chaves/valores não foram rejeitadas",
    )

    # 10. Payload de bundle com quebra de linha (`\n`/`\r`) em valor/chave ou timestamp ISO-8601
    newline_payload = {
        "host": {"build_version": "26300.10253\n"},
        "bad\rkey": "value",
    }
    newline_hits = _find_disallowed_line_break_paths(newline_payload)
    utc_newline_rejected = UTC_ISO_RE.fullmatch("2026-12-30T10:00:00Z\n") is None
    _record(
        "reject_trailing_newline_in_bundle_payload",
        len(newline_hits) >= 2 and utc_newline_rejected,
        "quebra de linha (\\n/\\r) em payload de bundle e timestamp UTC rejeitada em modo fail-closed"
        if len(newline_hits) >= 2 and utc_newline_rejected
        else f"falha ao rejeitar quebra de linha (hits={newline_hits}, utc_rejected={utc_newline_rejected})",
    )

    # 11. Digests SHA-256 degenerados com `\n`/`\r` final (`0*64\n`, `F*64\r\n`) devem ser rejeitados
    deg_nl_hits = _find_degenerate_sha256(
        {
            "sha256_zero_nl": f"{'0' * 64}\n",
            "sha256_ff_crlf": f"{'F' * 64}\r\n",
        }
    )
    _record(
        "reject_degenerate_sha256_with_trailing_newline",
        len(deg_nl_hits) == 2,
        "digests SHA-256 degenerados (0*64\\n e F*64\\r\\n) rejeitados em modo fail-closed"
        if len(deg_nl_hits) == 2
        else f"digests SHA-256 degenerados com quebra de linha não rejeitados: {deg_nl_hits}",
    )

    # 10. Separadores de linha Unicode (\u2028/\u2029) e byte NUL (\x00) devem falhar fechado
    unicode_nul_payload = {
        "host": {"build_version": "26300.10253\u2028"},
        "wsl": {"distro_name": "ArkheExec\u2029"},
        "bad\x00key": "value\x00",
    }
    unicode_nul_hits = _find_disallowed_line_break_paths(unicode_nul_payload)
    _record(
        "reject_unicode_line_separators_and_nul_in_bundle_payload",
        len(unicode_nul_hits) == 4,
        "caracteres \\u2028, \\u2029 e \\x00 em payload de bundle rejeitados em modo fail-closed"
        if len(unicode_nul_hits) == 4
        else f"falha ao rejeitar \\u2028/\\u2029/\\x00 (hits={unicode_nul_hits})",
    )

    # 11. Digest SHA-256 degenerado em caixa mista ("F"*32 + "f"*32) deve falhar fechado
    mixed_case_degenerate = {"ubuntu_image": {"sha256": ("F" * 32) + ("f" * 32)}}
    mixed_case_hits = _find_degenerate_sha256(mixed_case_degenerate)
    _record(
        "reject_mixed_case_degenerate_sha256",
        len(mixed_case_hits) == 1,
        "digest SHA-256 degenerado em caixa mista rejeitado em modo fail-closed"
        if len(mixed_case_hits) == 1
        else f"digest SHA-256 degenerado em caixa mista não foi rejeitado: {mixed_case_hits}",
    )

    # 12. Symlink em --bundle-dir (raiz ou arquivo escapando) deve falhar fechado
    with tempfile.TemporaryDirectory(prefix="arkhe_w11_selftest_") as tmp_dir_str:
        tmp_dir = Path(tmp_dir_str)
        outside = tmp_dir / "outside"
        outside.mkdir()
        outside_json = outside / "escape.json"
        outside_json.write_text('{"environment_id": "ARKHE-WIN11-WSL2-E1-001"}', encoding="utf-8")
        symlink_bundle = tmp_dir / "bundle"
        symlink_bundle.mkdir()
        (symlink_bundle / "escape.json").symlink_to(outside_json)
        symlink_result = validate_vm_bundle_dir(symlink_bundle, repo_root)
        symlink_rejected = (not symlink_result.passed) and any(
            "symlink" in err.lower() for err in symlink_result.errors
        )
    _record(
        "reject_symlink_in_bundle_dir",
        symlink_rejected,
        "symlink escapando de --bundle-dir rejeitado em modo fail-closed"
        if symlink_rejected
        else "symlink em --bundle-dir não foi rejeitado",
    )

    passed = bool(vectors) and all(v["passed"] for v in vectors) and not errors
    return GateCheckResult(
        name="self_test_negative_mutations",
        passed=passed,
        code="OK" if passed else "FAIL_CLOSED",
        errors=tuple(errors),
        details={"vectors": vectors, "vector_count": len(vectors)},
    )


def run_qualification_gate(
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
    check_locks_only: bool = False,
    self_test: bool = False,
    bundle_dir: Path | None = None,
) -> QualificationGateReport:
    """Executa o portão de qualificação Windows 11 & WSL2 em modo fail-closed."""
    checks: list[GateCheckResult] = []

    if check_locks_only and not self_test and bundle_dir is None:
        mode = "check_locks"
        checks.append(check_epistemic_locks_and_hashes(repo_root))
    else:
        if self_test and bundle_dir is not None:
            mode = "self_test_and_bundle"
        elif self_test:
            mode = "self_test"
        elif bundle_dir is not None:
            mode = "bundle_validation"
        else:
            mode = "default"

        checks.append(check_crosswalk_inventory(repo_root))
        checks.append(check_schemas_and_oracle_fixtures(repo_root))
        checks.append(check_epistemic_locks_and_hashes(repo_root))

        if self_test:
            checks.append(run_negative_self_test_vectors(repo_root))
        if bundle_dir is not None:
            checks.append(validate_vm_bundle_dir(bundle_dir, repo_root))

    all_errors: list[str] = []
    for item in checks:
        all_errors.extend(item.errors)

    deduped_errors = tuple(dict.fromkeys(all_errors))
    passed = bool(checks) and all(item.passed for item in checks) and not deduped_errors

    return QualificationGateReport(
        mode=mode,
        repo_root=repo_root.as_posix(),
        environment_id=EXPECTED_ENVIRONMENT_ID,
        passed=passed,
        canonical_locks=dict(CANONICAL_EPISTEMIC_LOCKS),
        checks=tuple(checks),
        errors=deduped_errors,
    )


def _build_arg_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para o portão de qualificação "
            "Windows 11 & WSL2 (ARKHE-WIN11-WSL2-E1-001), compatível com python3 -O."
        )
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help=(
            "Executa validação completa do repositório + autoteste negativo em memória "
            "comprovando rejeição fail-closed de mutações proibidas."
        ),
    )
    parser.add_argument(
        "--check-locks",
        action="store_true",
        help=(
            "Verifica a preservação integral das 9 travas epistêmicas e ausência de "
            "hashes SHA-256 fabricados nos artefatos Windows 11."
        ),
    )
    parser.add_argument(
        "--bundle-dir",
        type=Path,
        default=None,
        help=(
            "Diretório opcional contendo artefatos JSON coletados na VM descartável "
            "ARKHE-WIN11-WSL2-E1-001 para validação contra os schemas Draft 2020-12."
        ),
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz opcional do repositório arkhe-os (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="as_json",
        help="Emite o relatório estruturado em JSON determinístico na saída padrão.",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_arg_parser()
    args = parser.parse_args(argv)

    repo_root = args.repo_root.resolve()
    bundle_dir = args.bundle_dir

    report = run_qualification_gate(
        repo_root=repo_root,
        check_locks_only=bool(args.check_locks),
        self_test=bool(args.self_test),
        bundle_dir=bundle_dir,
    )

    if args.as_json:
        print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    else:
        status_label = "PASS" if report.passed else "FAIL_CLOSED"
        print(
            f"[{status_label}] Windows 11 & WSL2 Qualification Gate "
            f"(mode={report.mode}, environment_id={report.environment_id})"
        )
        for check in report.checks:
            check_label = "PASS" if check.passed else "FAIL"
            print(f"  - [{check_label}] {check.name} ({check.code})")
        for err in report.errors:
            print(f"  ! {err}", file=sys.stderr)

    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
