#!/usr/bin/env python3
"""Verificador CLI offline fail-closed de ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-schema`: valida o fechamento Draft 2020-12 (`additionalProperties: false`
   recursivo) de `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`,
   a cobertura 1:1 de `ASFC-01..ASFC-07`, a matriz normativa `RA-01.2` (`RA-01.2-R01..R08`
   com `snapshot_only_permitted = false` e `stale_generation_permitted = false`), os 20
   cenários fechados `ASFC-41..ASFC-60` e a preservação integral das travas epistêmicas
   pré-implementação.
2. `--record <path>`: valida um registro `aos.asfc.decision.record.v0.1` contra o schema
   Draft 2020-12 e impõe invariantes semânticos fail-closed (`ASFC-01..ASFC-07` e `RA-01.2`),
   rejeitando `SNAPSHOT_ONLY`, isolamento insuficiente, geração obsoleta (`<=`), divergência
   de escopo de fencing, lease expirado/revogado, ambiguidade de partição, retomada
   pós-cicatrização sem revalidação, revogação obsoleta, double-spend concorrente,
   auto-atestação, digest degenerado e relaxamento de travas epistêmicas.
3. `--self-test`: executa `--check-schema` no repositório alvo e uma bateria determinística
   em memória com casos positivos e negativos (incluindo rejeição explícita de `SNAPSHOT_ONLY`,
   geração obsoleta `<` e `==`, mutações de schema, matriz `RA-01.2` e travas epistêmicas).
4. `--json`: emite relatório JSON determinístico (`sort_keys=True`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from collections.abc import Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]
DEFAULT_SCHEMA_REL = Path(
    "docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)

CONTRACT_ID = "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1"
SHORT_ID = "ASFC-v0.1"
RECORD_SCHEMA_VERSION = "aos.asfc.decision.record.v0.1"
REPORT_SCHEMA_VERSION = "aos.asfc.contract.verifier.report.v0.1"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

EXPECTED_INVARIANT_IDS: tuple[str, ...] = tuple(f"ASFC-{i:02d}" for i in range(1, 8))
EXPECTED_RA_01_2_RULE_IDS: tuple[str, ...] = tuple(f"RA-01.2-R{i:02d}" for i in range(1, 9))
EXPECTED_SCENARIO_IDS: tuple[str, ...] = tuple(f"ASFC-{i:02d}" for i in range(41, 61))
EXPECTED_DOWNSTREAM_CONSUMERS: tuple[str, ...] = (
    "u9d5cRrs1Gw",
    "F_Prdi-qgS4",
    "hZZo-djVKmw",
    "eisL3Ou4bH4",
)

REQUIRED_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "BUILD": "NOT_AUTHORIZED",
    "TESTS": "NOT_RUN",
    "HOMOLOGATION": "NOT_ESTABLISHED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "PRODUCTION_CONFIG = NOT_GENERATED",
    "BUILD = NOT_AUTHORIZED",
    "TESTS = NOT_RUN",
    "HOMOLOGATION = NOT_ESTABLISHED",
    "FREEZE = NOT_AUTHORIZED",
)

FORBIDDEN_PROMOTED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = AUTHORIZED",
    "PRODUCTION_CONFIG = GENERATED",
    "BUILD = AUTHORIZED",
    "TESTS = PASSED",
    "HOMOLOGATION = ESTABLISHED",
    "FREEZE = AUTHORIZED",
)

REQUIRED_SCHEMA_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "record_id",
    "substrate",
    "scenario_id",
    "invariant_id",
    "ra_01_2_rule",
    "authority_operation",
    "serialization_context",
    "fencing_context",
    "revocation_context",
    "evaluation",
    "epistemic_locks",
    "record_digest",
)

PARTITION_HOLD_STATES: frozenset[str] = frozenset({"PARTITIONED", "SPLIT_BRAIN", "QUORUM_LOST"})
WEAK_ISOLATION_LEVELS: frozenset[str] = frozenset({"READ_COMMITTED", "EVENTUAL_CONSISTENCY"})

SHA256_PREFIXED_RE = re.compile(r"^sha256:[0-9a-f]{64}$")
UTC_ISO_RE = re.compile(
    r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})$"
)
DEGENERATE_SHA256_DIGESTS: frozenset[str] = frozenset(
    {
        f"sha256:{'0' * 64}",
        f"sha256:{'f' * 64}",
    }
)


class AsfcContractError(ValueError):
    """Erro fail-closed lançado em violações de leitura JSON, schema ou invariantes ASFC."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code


@dataclass(frozen=True)
class GateViolation:
    """Violação fail-closed estruturada e determinística."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class AsfcVerificationReport:
    """Relatório consolidado e determinístico do verificador ASFC v0.1."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    schema_sha256: str
    violations: tuple[GateViolation, ...]
    schema_summary: dict[str, Any] | None = None
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "downstream_consumers": list(EXPECTED_DOWNSTREAM_CONSUMERS),
            "mode": self.mode,
            "passed": self.passed,
            "required_lock_tokens": list(REQUIRED_LOCK_TOKENS),
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": REPORT_SCHEMA_VERSION,
            "short_id": SHORT_ID,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.schema_summary is not None:
            payload["schema_summary"] = self.schema_summary
        if self.record_summary is not None:
            payload["record_summary"] = self.record_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker Draft 2020-12 com validação estrita RFC 3339 de `date-time`."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if not UTC_ISO_RE.fullmatch(value):
            raise ValueError(f"timestamp RFC 3339 inválido: {value!r}")
        normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
        datetime.fromisoformat(normalized)
        return True

    return checker


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AsfcContractError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise AsfcContractError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito sem chaves duplicadas nem NaN/Infinity."""
    if not raw_text.strip():
        raise AsfcContractError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise AsfcContractError("JSON_INVALID", f"JSON inválido em {source_label}: {exc}") from exc

    if not isinstance(parsed, dict):
        raise AsfcContractError(
            "JSON_ROOT_NOT_OBJECT",
            f"raiz JSON deve ser um objeto em {source_label}",
        )
    return parsed


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str, str]:
    """Lê arquivo JSON UTF-8 sem BOM e retorna `(objeto, texto_bruto, sha256:<hex>)`."""
    if not path.is_file():
        raise AsfcContractError(
            "MISSING_ARTIFACT",
            f"artefato JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AsfcContractError(
            "IO_READ_ERROR",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AsfcContractError(
            "UTF8_BOM_FORBIDDEN",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AsfcContractError(
            "UTF8_DECODE_ERROR",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    parsed = loads_strict_json_object(raw_text, path.as_posix())
    return parsed, raw_text, digest


def _check_recursive_closed_objects(node: Any, path: str, violations: list[GateViolation]) -> None:
    """Verifica recursivamente que todo nó `type: "object"` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        node_type = node.get("type")
        is_object_node = node_type == "object" or (
            isinstance(node_type, list) and "object" in node_type
        )
        if is_object_node and node.get("additionalProperties") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_OBJECT_NOT_CLOSED",
                    f"nó de objeto sem additionalProperties=false em {path}",
                )
            )
        for key, value in node.items():
            _check_recursive_closed_objects(value, f"{path}.{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_recursive_closed_objects(item, f"{path}[{idx}]", violations)


def validate_asfc_schema(
    schema: dict[str, Any], raw_schema_text: str
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Valida em modo fail-closed o schema Draft 2020-12 do contrato ASFC v0.1."""
    violations: list[GateViolation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            GateViolation(
                "SCHEMA_DRAFT_INVALID",
                f"$schema deve ser {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            GateViolation(
                "SCHEMA_METASCHEMA_INVALID",
                f"schema Draft 2020-12 inválido: {exc.message}",
            )
        )

    _check_recursive_closed_objects(schema, "$", violations)

    for forbidden in FORBIDDEN_PROMOTED_LOCK_TOKENS:
        if forbidden in raw_schema_text:
            violations.append(
                GateViolation(
                    "FORBIDDEN_LOCK_PROMOTION",
                    f"token de trava promovido proibido encontrado no schema: {forbidden}",
                )
            )

    required_fields = schema.get("required")
    if not isinstance(required_fields, list):
        violations.append(
            GateViolation("SCHEMA_REQUIRED_MISSING", "lista raiz 'required' ausente no schema")
        )
    else:
        for field_name in REQUIRED_SCHEMA_FIELDS:
            if field_name not in required_fields:
                violations.append(
                    GateViolation(
                        "SCHEMA_REQUIRED_FIELD_MISSING",
                        f"campo obrigatório ausente em schema.required: {field_name}",
                    )
                )

    seen_invariants: list[str] = []
    seen_rules: list[str] = []
    seen_scenarios: list[str] = []

    meta = schema.get("x-aos-contract")
    if not isinstance(meta, dict):
        violations.append(
            GateViolation(
                "SCHEMA_METADATA_MISSING",
                "bloco normativo 'x-aos-contract' ausente no schema",
            )
        )
    else:
        if meta.get("contract_id") != CONTRACT_ID:
            violations.append(
                GateViolation(
                    "SCHEMA_CONTRACT_ID_MISMATCH",
                    f"x-aos-contract.contract_id inválido: {meta.get('contract_id')!r}",
                )
            )
        if meta.get("short_id") != SHORT_ID:
            violations.append(
                GateViolation(
                    "SCHEMA_SHORT_ID_MISMATCH",
                    f"x-aos-contract.short_id inválido: {meta.get('short_id')!r}",
                )
            )
        if meta.get("substrate") != CANONICAL_SUBSTRATE:
            violations.append(
                GateViolation(
                    "SCHEMA_SUBSTRATE_MISMATCH",
                    f"x-aos-contract.substrate inválido: {meta.get('substrate')!r}",
                )
            )
        if meta.get("epistemic_status") != "SPECIFIED_DRAFT":
            violations.append(
                GateViolation(
                    "SCHEMA_EPISTEMIC_LOCK_INVALID",
                    "x-aos-contract.epistemic_status deve permanecer 'SPECIFIED_DRAFT'",
                )
            )
        if meta.get("implementation_status") != "NOT_AUTHORIZED":
            violations.append(
                GateViolation(
                    "SCHEMA_EPISTEMIC_LOCK_INVALID",
                    "x-aos-contract.implementation_status deve permanecer 'NOT_AUTHORIZED'",
                )
            )
        if meta.get("homologation_status") != "NOT_ESTABLISHED":
            violations.append(
                GateViolation(
                    "SCHEMA_EPISTEMIC_LOCK_INVALID",
                    "x-aos-contract.homologation_status deve permanecer 'NOT_ESTABLISHED'",
                )
            )
        if meta.get("freeze_status") != "FREEZE_NOT_AUTHORIZED":
            violations.append(
                GateViolation(
                    "SCHEMA_EPISTEMIC_LOCK_INVALID",
                    "x-aos-contract.freeze_status deve permanecer 'FREEZE_NOT_AUTHORIZED'",
                )
            )
        if meta.get("self_attestation_rule") != "verifier_identity != executor_identity":
            violations.append(
                GateViolation(
                    "SCHEMA_SELF_ATTESTATION_RULE_INVALID",
                    "x-aos-contract.self_attestation_rule deve exigir verifier_identity != executor_identity",
                )
            )
        if meta.get("locks") != REQUIRED_LOCKS:
            violations.append(
                GateViolation(
                    "SCHEMA_LOCKS_INVALID",
                    f"x-aos-contract.locks divergente das travas obrigatórias: {meta.get('locks')!r}",
                )
            )
        lock_tokens = meta.get("lock_tokens")
        if not isinstance(lock_tokens, list):
            violations.append(
                GateViolation(
                    "SCHEMA_LOCK_TOKENS_MISSING",
                    "x-aos-contract.lock_tokens ausente",
                )
            )
        else:
            for token in REQUIRED_LOCK_TOKENS:
                if token not in lock_tokens:
                    violations.append(
                        GateViolation(
                            "SCHEMA_LOCK_TOKEN_MISSING",
                            f"trava obrigatória ausente em x-aos-contract.lock_tokens: {token}",
                        )
                    )

        boundaries = meta.get("epistemic_boundaries")
        if not isinstance(boundaries, dict) or any(
            boundaries.get(key) is not True
            for key in (
                "spec_is_not_implementation",
                "self_test_is_not_runtime_proof",
                "snapshot_only_is_not_serializable_authority",
                "deny_is_not_threat_eliminated",
            )
        ):
            violations.append(
                GateViolation(
                    "SCHEMA_EPISTEMIC_BOUNDARIES_INVALID",
                    "x-aos-contract.epistemic_boundaries deve fixar todas as travas epistêmicas em true",
                )
            )

        consumers = meta.get("downstream_consumers")
        if not isinstance(consumers, list) or not all(
            consumer in consumers for consumer in EXPECTED_DOWNSTREAM_CONSUMERS
        ):
            violations.append(
                GateViolation(
                    "SCHEMA_CONSUMERS_INVALID",
                    "x-aos-contract.downstream_consumers deve declarar u9d5cRrs1Gw, F_Prdi-qgS4, hZZo-djVKmw e eisL3Ou4bH4",
                )
            )

        # Validação ASFC-01..07
        invariants = meta.get("invariants")
        if not isinstance(invariants, list) or len(invariants) != len(EXPECTED_INVARIANT_IDS):
            violations.append(
                GateViolation(
                    "SCHEMA_INVARIANTS_INVALID",
                    "x-aos-contract.invariants deve declarar exatamente 7 invariantes (ASFC-01..ASFC-07)",
                )
            )
        else:
            for idx, item in enumerate(invariants):
                if not isinstance(item, dict):
                    violations.append(
                        GateViolation(
                            "SCHEMA_INVARIANTS_INVALID",
                            f"invariants[{idx}] deve ser objeto JSON",
                        )
                    )
                    continue
                inv_id = item.get("invariant_id")
                stmt = item.get("statement_pt_br")
                if isinstance(inv_id, str):
                    seen_invariants.append(inv_id)
                if not isinstance(stmt, str) or not stmt.strip():
                    violations.append(
                        GateViolation(
                            "SCHEMA_INVARIANTS_INVALID",
                            f"invariante {inv_id!r} sem statement_pt_br não vazio",
                        )
                    )
            if sorted(seen_invariants) != list(EXPECTED_INVARIANT_IDS):
                violations.append(
                    GateViolation(
                        "SCHEMA_INVARIANTS_INVALID",
                        f"conjunto ASFC-01..07 incompleto ou duplicado: {seen_invariants}",
                    )
                )

        # Validação matriz RA-01.2
        matrix = meta.get("ra_01_2_matrix")
        if not isinstance(matrix, dict):
            violations.append(
                GateViolation(
                    "SCHEMA_RA_01_2_INVALID",
                    "x-aos-contract.ra_01_2_matrix ausente no schema",
                )
            )
        else:
            if matrix.get("matrix_id") != "RA-01.2":
                violations.append(
                    GateViolation(
                        "SCHEMA_RA_01_2_INVALID",
                        f"ra_01_2_matrix.matrix_id deve ser 'RA-01.2', obtido {matrix.get('matrix_id')!r}",
                    )
                )
            if matrix.get("snapshot_only_permitted") is not False:
                violations.append(
                    GateViolation(
                        "SCHEMA_RA_01_2_INVALID",
                        "ra_01_2_matrix.snapshot_only_permitted deve ser false",
                    )
                )
            if matrix.get("stale_generation_permitted") is not False:
                violations.append(
                    GateViolation(
                        "SCHEMA_RA_01_2_INVALID",
                        "ra_01_2_matrix.stale_generation_permitted deve ser false",
                    )
                )
            rules = matrix.get("rules")
            if not isinstance(rules, list) or len(rules) != len(EXPECTED_RA_01_2_RULE_IDS):
                violations.append(
                    GateViolation(
                        "SCHEMA_RA_01_2_INVALID",
                        "ra_01_2_matrix.rules deve conter exatamente 8 regras (RA-01.2-R01..R08)",
                    )
                )
            else:
                snapshot_rule_ok = False
                stale_rule_ok = False
                for idx, rule in enumerate(rules):
                    if not isinstance(rule, dict):
                        violations.append(
                            GateViolation(
                                "SCHEMA_RA_01_2_INVALID",
                                f"ra_01_2_matrix.rules[{idx}] deve ser objeto JSON",
                            )
                        )
                        continue
                    rule_id = rule.get("rule_id")
                    if isinstance(rule_id, str):
                        seen_rules.append(rule_id)
                    if (
                        rule.get("isolation_level") == "SNAPSHOT_ONLY"
                        and rule.get("mandatory_verdict") == "REJECT_FAIL_CLOSED"
                        and rule.get("rejection_code") == "REJECT_SNAPSHOT_ONLY_FORBIDDEN"
                    ):
                        snapshot_rule_ok = True
                    if (
                        rule.get("fencing_condition")
                        == "fencing_generation <= last_committed_generation"
                        and rule.get("mandatory_verdict") == "REJECT_FAIL_CLOSED"
                        and rule.get("rejection_code") == "REJECT_STALE_GENERATION"
                    ):
                        stale_rule_ok = True

                if sorted(seen_rules) != list(EXPECTED_RA_01_2_RULE_IDS):
                    violations.append(
                        GateViolation(
                            "SCHEMA_RA_01_2_INVALID",
                            f"conjunto RA-01.2-R01..R08 incompleto ou duplicado: {seen_rules}",
                        )
                    )
                if not snapshot_rule_ok:
                    violations.append(
                        GateViolation(
                            "SCHEMA_RA_01_2_INVALID",
                            "matriz RA-01.2 deve mapear SNAPSHOT_ONLY para REJECT_SNAPSHOT_ONLY_FORBIDDEN",
                        )
                    )
                if not stale_rule_ok:
                    violations.append(
                        GateViolation(
                            "SCHEMA_RA_01_2_INVALID",
                            "matriz RA-01.2 deve mapear geração obsoleta (<=) para REJECT_STALE_GENERATION",
                        )
                    )

        # Validação cenários ASFC-41..60
        scenarios = meta.get("scenarios")
        if not isinstance(scenarios, list) or len(scenarios) != len(EXPECTED_SCENARIO_IDS):
            violations.append(
                GateViolation(
                    "SCHEMA_SCENARIOS_INVALID",
                    "x-aos-contract.scenarios deve declarar exatamente 20 cenários (ASFC-41..ASFC-60)",
                )
            )
        else:
            valid_invariants = set(EXPECTED_INVARIANT_IDS)
            valid_rules = set(EXPECTED_RA_01_2_RULE_IDS)
            for idx, scenario in enumerate(scenarios):
                if not isinstance(scenario, dict):
                    violations.append(
                        GateViolation(
                            "SCHEMA_SCENARIOS_INVALID",
                            f"scenarios[{idx}] deve ser objeto JSON",
                        )
                    )
                    continue
                sc_id = scenario.get("scenario_id")
                if isinstance(sc_id, str):
                    seen_scenarios.append(sc_id)
                if scenario.get("invariant_id") not in valid_invariants:
                    violations.append(
                        GateViolation(
                            "SCHEMA_SCENARIOS_INVALID",
                            f"cenário {sc_id!r} referencia invariant_id inválido: {scenario.get('invariant_id')!r}",
                        )
                    )
                if scenario.get("ra_01_2_rule") not in valid_rules:
                    violations.append(
                        GateViolation(
                            "SCHEMA_SCENARIOS_INVALID",
                            f"cenário {sc_id!r} referencia ra_01_2_rule inválida: {scenario.get('ra_01_2_rule')!r}",
                        )
                    )
            if sorted(seen_scenarios) != list(EXPECTED_SCENARIO_IDS):
                violations.append(
                    GateViolation(
                        "SCHEMA_SCENARIOS_INVALID",
                        f"conjunto ASFC-41..60 incompleto ou duplicado: {seen_scenarios}",
                    )
                )

    props = schema.get("properties")
    if isinstance(props, dict):
        fencing_props = props.get("fencing_context", {}).get("properties", {})
        if fencing_props.get("allow_stale_generation", {}).get("const") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_FENCING_LOCK_INVALID",
                    "fencing_context.allow_stale_generation deve fixar const=false",
                )
            )
        if fencing_props.get("allow_snapshot_only", {}).get("const") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_FENCING_LOCK_INVALID",
                    "fencing_context.allow_snapshot_only deve fixar const=false",
                )
            )
        eval_props = props.get("evaluation", {}).get("properties", {})
        if eval_props.get("self_attestation_allowed", {}).get("const") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_SELF_ATTESTATION_RULE_INVALID",
                    "evaluation.self_attestation_allowed deve fixar const=false",
                )
            )
        lock_props = props.get("epistemic_locks", {}).get("properties", {})
        for lock_key, expected_val in REQUIRED_LOCKS.items():
            if lock_props.get(lock_key, {}).get("const") != expected_val:
                violations.append(
                    GateViolation(
                        "SCHEMA_LOCK_CONST_INVALID",
                        f"epistemic_locks.{lock_key} deve fixar const={expected_val!r}",
                    )
                )

    summary: dict[str, Any] = {
        "invariants_count": len(seen_invariants),
        "invariants_expected": len(EXPECTED_INVARIANT_IDS),
        "ra_01_2_rules_count": len(seen_rules),
        "ra_01_2_rules_expected": len(EXPECTED_RA_01_2_RULE_IDS),
        "scenarios_count": len(seen_scenarios),
        "scenarios_expected": len(EXPECTED_SCENARIO_IDS),
    }
    return violations, summary


def validate_asfc_record(
    record: dict[str, Any], schema: dict[str, Any]
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Valida um registro `aos.asfc.decision.record.v0.1` contra schema e semântica ASFC/RA-01.2."""
    violations: list[GateViolation] = []

    validator = Draft202012Validator(schema, format_checker=_build_strict_format_checker())
    schema_errors = sorted(
        validator.iter_errors(record),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    for err in schema_errors:
        loc = ".".join(str(part) for part in err.absolute_path) or "$"
        violations.append(GateViolation("SCHEMA_VALIDATION_ERROR", f"{loc}: {err.message}"))

    ser = record.get("serialization_context")
    fen = record.get("fencing_context")
    rev = record.get("revocation_context")
    ev = record.get("evaluation")
    locks = record.get("epistemic_locks")
    digest = record.get("record_digest")

    verdict = ev.get("verdict") if isinstance(ev, dict) else None
    rejection_code = ev.get("rejection_code") if isinstance(ev, dict) else None

    # ASFC-07: travas epistêmicas e digest não degenerado
    if isinstance(locks, dict):
        for lock_key, expected_val in REQUIRED_LOCKS.items():
            if locks.get(lock_key) != expected_val:
                violations.append(
                    GateViolation(
                        "EPISTEMIC_LOCK_VIOLATED",
                        f"epistemic_locks.{lock_key} deve permanecer {expected_val!r}, obtido {locks.get(lock_key)!r}",
                    )
                )
    if isinstance(digest, str) and digest in DEGENERATE_SHA256_DIGESTS:
        violations.append(
            GateViolation(
                "DEGENERATE_DIGEST_FORBIDDEN",
                f"record_digest degenerado proibido (fail-closed): {digest}",
            )
        )

    # ASFC-07: separação executor_identity != verifier_identity
    if isinstance(ev, dict):
        exec_id = ev.get("executor_identity")
        ver_id = ev.get("verifier_identity")
        if (
            isinstance(exec_id, str)
            and isinstance(ver_id, str)
            and exec_id.strip().lower() == ver_id.strip().lower()
        ):
            violations.append(
                GateViolation(
                    "SELF_ATTESTATION_DETECTED",
                    f"auto-atestação proibida: verifier_identity ({ver_id!r}) == executor_identity ({exec_id!r})",
                )
            )
        if verdict == "ALLOW_SERIALIZED" and rejection_code is not None:
            violations.append(
                GateViolation(
                    "VERDICT_REJECTION_CODE_MISMATCH",
                    "verdict=ALLOW_SERIALIZED exige rejection_code=null",
                )
            )
        if verdict != "ALLOW_SERIALIZED" and not isinstance(rejection_code, str):
            violations.append(
                GateViolation(
                    "VERDICT_REJECTION_CODE_MISMATCH",
                    f"verdict={verdict!r} exige rejection_code explícito não nulo",
                )
            )

    # ASFC-01 / RA-01.2-R02 & R03: proibição de SNAPSHOT_ONLY e isolamento fraco
    if isinstance(ser, dict):
        iso = ser.get("isolation_level")
        if iso == "SNAPSHOT_ONLY":
            if verdict == "ALLOW_SERIALIZED" or rejection_code != "REJECT_SNAPSHOT_ONLY_FORBIDDEN":
                violations.append(
                    GateViolation(
                        "SNAPSHOT_ONLY_FORBIDDEN",
                        "RA-01.2-R02: SNAPSHOT_ONLY nunca pode ser autorizado; exige REJECT_FAIL_CLOSED com REJECT_SNAPSHOT_ONLY_FORBIDDEN",
                    )
                )
        elif iso in WEAK_ISOLATION_LEVELS:
            if verdict == "ALLOW_SERIALIZED" or rejection_code != "REJECT_ISOLATION_INSUFFICIENT":
                violations.append(
                    GateViolation(
                        "ISOLATION_LEVEL_INSUFFICIENT",
                        f"RA-01.2-R03: isolamento {iso!r} insuficiente para autoridade; exige REJECT_ISOLATION_INSUFFICIENT",
                    )
                )

        # ASFC-03: reserva atômica pré-efeito e proteção contra double-spend concorrente
        if verdict == "ALLOW_SERIALIZED":
            if (
                ser.get("concurrent_reservation_conflict") is True
                or ser.get("atomic_pre_effect_reservation") is not True
                or (
                    isinstance(ser.get("max_uses_remaining"), int)
                    and not isinstance(ser.get("max_uses_remaining"), bool)
                    and ser["max_uses_remaining"] < 1
                )
            ):
                violations.append(
                    GateViolation(
                        "CONCURRENT_DOUBLE_SPEND_OR_UNRESERVED",
                        "ASFC-03: ALLOW_SERIALIZED exige atomic_pre_effect_reservation=true, max_uses_remaining>=1 e ausência de conflito concorrente",
                    )
                )

    # ASFC-02 / ASFC-04 / ASFC-06: generation fencing, escopo, lease e partição
    if isinstance(fen, dict):
        gen = fen.get("fencing_generation")
        last_gen = fen.get("last_committed_generation")
        if (
            isinstance(gen, int)
            and not isinstance(gen, bool)
            and isinstance(last_gen, int)
            and not isinstance(last_gen, bool)
            and gen <= last_gen
        ):
            if verdict == "ALLOW_SERIALIZED" or rejection_code != "REJECT_STALE_GENERATION":
                violations.append(
                    GateViolation(
                        "STALE_GENERATION_FORBIDDEN",
                        f"ASFC-02/RA-01.2-R04: geração obsoleta (fencing_generation={gen} <= last_committed_generation={last_gen}) deve ser rejeitada com REJECT_STALE_GENERATION",
                    )
                )

        scope_res = fen.get("fencing_scope_resource_id")
        target_res = fen.get("target_resource_id")
        if (
            isinstance(scope_res, str)
            and isinstance(target_res, str)
            and scope_res != target_res
            and verdict == "ALLOW_SERIALIZED"
        ):
            violations.append(
                GateViolation(
                    "FENCING_SCOPE_MISMATCH",
                    f"ASFC-02: fencing_scope_resource_id ({scope_res!r}) diverge de target_resource_id ({target_res!r})",
                )
            )

        lease_state = fen.get("lease_state")
        if lease_state != "ACTIVE" and verdict == "ALLOW_SERIALIZED":
            violations.append(
                GateViolation(
                    "LEASE_EXPIRED_OR_REVOKED",
                    f"RA-01.2-R06: lease_state={lease_state!r} não permite ALLOW_SERIALIZED",
                )
            )

        partition_state = fen.get("partition_state")
        if partition_state in PARTITION_HOLD_STATES and verdict == "ALLOW_SERIALIZED":
            violations.append(
                GateViolation(
                    "PARTITION_AMBIGUITY_HOLD_REQUIRED",
                    f"ASFC-04/RA-01.2-R07: partition_state={partition_state!r} exige HOLD_PARTITION_AMBIGUITY",
                )
            )
        if partition_state == "HEALED_UNREVALIDATED" and verdict == "ALLOW_SERIALIZED":
            violations.append(
                GateViolation(
                    "FENCING_REVALIDATION_REQUIRED",
                    "ASFC-06/RA-01.2-R08: partition_state=HEALED_UNREVALIDATED exige revalidação de fencing antes de ALLOW_SERIALIZED",
                )
            )

    # ASFC-05: monotonicidade de revogação
    if isinstance(rev, dict):
        cap_ep = rev.get("capability_revocation_epoch")
        act_ep = rev.get("active_revocation_epoch")
        cap_seq = rev.get("capability_revocation_sequence")
        act_seq = rev.get("active_revocation_sequence")
        if (
            isinstance(cap_ep, int)
            and not isinstance(cap_ep, bool)
            and isinstance(act_ep, int)
            and not isinstance(act_ep, bool)
            and isinstance(cap_seq, int)
            and not isinstance(cap_seq, bool)
            and isinstance(act_seq, int)
            and not isinstance(act_seq, bool)
        ):
            stale_rev = cap_ep < act_ep or (cap_ep == act_ep and cap_seq < act_seq)
            if stale_rev and verdict == "ALLOW_SERIALIZED":
                violations.append(
                    GateViolation(
                        "STALE_REVOCATION_EPOCH",
                        f"ASFC-05/RA-01.2-R05: estado de revogação obsoleto ({cap_ep}, {cap_seq}) < ({act_ep}, {act_seq})",
                    )
                )

    summary: dict[str, Any] = {
        "record_id": record.get("record_id"),
        "scenario_id": record.get("scenario_id"),
        "invariant_id": record.get("invariant_id"),
        "ra_01_2_rule": record.get("ra_01_2_rule"),
        "verdict": verdict,
        "rejection_code": rejection_code,
        "violation_count": len(violations),
    }
    return violations, summary


def build_valid_record_fixture(
    *,
    scenario_id: str = "ASFC-41",
    invariant_id: str = "ASFC-01",
    ra_01_2_rule: str = "RA-01.2-R01",
    partition_state: str = "HEALTHY",
) -> dict[str, Any]:
    """Constrói fixture determinística de registro ASFC válido em isolamento SERIALIZABLE."""
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "record_id": f"asfc-rec-{scenario_id.lower()}-001",
        "substrate": CANONICAL_SUBSTRATE,
        "scenario_id": scenario_id,
        "invariant_id": invariant_id,
        "ra_01_2_rule": ra_01_2_rule,
        "authority_operation": "effect_dispatch",
        "serialization_context": {
            "isolation_level": "SERIALIZABLE",
            "linearizable_read_required": True,
            "atomic_pre_effect_reservation": True,
            "max_uses_remaining": 1,
            "concurrent_reservation_conflict": False,
        },
        "fencing_context": {
            "fencing_generation": 42,
            "last_committed_generation": 41,
            "fencing_token_id": "fence-tok-resource-alpha-0042",
            "fencing_scope_resource_id": "aos://resource/ledger/alpha",
            "target_resource_id": "aos://resource/ledger/alpha",
            "lease_state": "ACTIVE",
            "partition_state": partition_state,
            "allow_stale_generation": False,
            "allow_snapshot_only": False,
            "require_post_heal_revalidation": True,
        },
        "revocation_context": {
            "capability_revocation_epoch": 7,
            "active_revocation_epoch": 7,
            "capability_revocation_sequence": 12,
            "active_revocation_sequence": 12,
        },
        "evaluation": {
            "verdict": "ALLOW_SERIALIZED",
            "rejection_code": None,
            "executor_identity": "aos-authorized-executor-node-01",
            "verifier_identity": "aos-independent-verifier-node-02",
            "self_attestation_allowed": False,
        },
        "epistemic_locks": dict(REQUIRED_LOCKS),
        "record_digest": "sha256:" + ("a1b2c3d4" * 8),
    }


def run_self_test(
    schema: dict[str, Any], raw_schema_text: str
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Executa bateria determinística positiva e negativa em memória (compatível com python3 -O)."""
    violations: list[GateViolation] = []
    case_results: list[dict[str, Any]] = []

    def _record_case(
        name: str,
        *,
        expected_pass: bool,
        actual_violations: list[GateViolation],
        required_code: str | None = None,
    ) -> None:
        actual_pass = len(actual_violations) == 0
        codes = sorted({v.code for v in actual_violations})
        ok = actual_pass == expected_pass and (required_code is None or required_code in codes)
        case_results.append(
            {
                "name": name,
                "expected_pass": expected_pass,
                "actual_pass": actual_pass,
                "required_code": required_code,
                "violation_codes": codes,
                "ok": ok,
            }
        )
        if not ok:
            violations.append(
                GateViolation(
                    "SELF_TEST_CASE_FAILED",
                    f"caso self-test {name!r} falhou (expected_pass={expected_pass}, "
                    f"actual_pass={actual_pass}, required_code={required_code!r}, codes={codes})",
                )
            )

    # 1. Positivo: registro válido ASFC-41 em SERIALIZABLE com geração fresca.
    base_allow = build_valid_record_fixture()
    _record_case(
        "positive_asfc41_serialized_allow",
        expected_pass=True,
        actual_violations=validate_asfc_record(base_allow, schema)[0],
    )

    # 2. Positivo: registro válido ASFC-57 pós-cicatrização revalidado.
    post_heal_allow = build_valid_record_fixture(
        scenario_id="ASFC-57",
        invariant_id="ASFC-06",
        ra_01_2_rule="RA-01.2-R01",
        partition_state="HEALED_REVALIDATED",
    )
    _record_case(
        "positive_asfc57_post_heal_revalidated",
        expected_pass=True,
        actual_violations=validate_asfc_record(post_heal_allow, schema)[0],
    )

    # 3. Positivo: registro de auditoria corretamente rejeitando SNAPSHOT_ONLY (ASFC-42).
    rejected_snapshot_audit = build_valid_record_fixture(
        scenario_id="ASFC-42",
        invariant_id="ASFC-01",
        ra_01_2_rule="RA-01.2-R02",
    )
    rejected_snapshot_audit["serialization_context"]["isolation_level"] = "SNAPSHOT_ONLY"
    rejected_snapshot_audit["evaluation"]["verdict"] = "REJECT_FAIL_CLOSED"
    rejected_snapshot_audit["evaluation"]["rejection_code"] = "REJECT_SNAPSHOT_ONLY_FORBIDDEN"
    _record_case(
        "positive_asfc42_snapshot_only_rejected_audit",
        expected_pass=True,
        actual_violations=validate_asfc_record(rejected_snapshot_audit, schema)[0],
    )

    # 4. Positivo: registro de auditoria corretamente rejeitando geração obsoleta (ASFC-45).
    rejected_stale_audit = build_valid_record_fixture(
        scenario_id="ASFC-45",
        invariant_id="ASFC-02",
        ra_01_2_rule="RA-01.2-R04",
    )
    rejected_stale_audit["fencing_context"]["fencing_generation"] = 40
    rejected_stale_audit["fencing_context"]["last_committed_generation"] = 41
    rejected_stale_audit["evaluation"]["verdict"] = "REJECT_FAIL_CLOSED"
    rejected_stale_audit["evaluation"]["rejection_code"] = "REJECT_STALE_GENERATION"
    _record_case(
        "positive_asfc45_stale_generation_rejected_audit",
        expected_pass=True,
        actual_violations=validate_asfc_record(rejected_stale_audit, schema)[0],
    )

    # 5. Negativo: tentativa de autorizar SNAPSHOT_ONLY (ASFC-42/43/44).
    snapshot_allow = copy.deepcopy(base_allow)
    snapshot_allow["scenario_id"] = "ASFC-42"
    snapshot_allow["ra_01_2_rule"] = "RA-01.2-R02"
    snapshot_allow["serialization_context"]["isolation_level"] = "SNAPSHOT_ONLY"
    _record_case(
        "negative_snapshot_only_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(snapshot_allow, schema)[0],
        required_code="SNAPSHOT_ONLY_FORBIDDEN",
    )

    # 6. Negativo: tentativa de autorizar READ_COMMITTED (ASFC-49).
    weak_iso_allow = copy.deepcopy(base_allow)
    weak_iso_allow["scenario_id"] = "ASFC-49"
    weak_iso_allow["ra_01_2_rule"] = "RA-01.2-R03"
    weak_iso_allow["serialization_context"]["isolation_level"] = "READ_COMMITTED"
    _record_case(
        "negative_read_committed_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(weak_iso_allow, schema)[0],
        required_code="ISOLATION_LEVEL_INSUFFICIENT",
    )

    # 7. Negativo: geração obsoleta estritamente menor (gen < last_committed_generation).
    stale_lt = copy.deepcopy(base_allow)
    stale_lt["scenario_id"] = "ASFC-45"
    stale_lt["invariant_id"] = "ASFC-02"
    stale_lt["ra_01_2_rule"] = "RA-01.2-R04"
    stale_lt["fencing_context"]["fencing_generation"] = 40
    stale_lt["fencing_context"]["last_committed_generation"] = 41
    _record_case(
        "negative_stale_generation_less_than",
        expected_pass=False,
        actual_violations=validate_asfc_record(stale_lt, schema)[0],
        required_code="STALE_GENERATION_FORBIDDEN",
    )

    # 8. Negativo: geração obsoleta igual ao piso comprometido (gen == last_committed_generation).
    stale_eq = copy.deepcopy(base_allow)
    stale_eq["scenario_id"] = "ASFC-46"
    stale_eq["invariant_id"] = "ASFC-02"
    stale_eq["ra_01_2_rule"] = "RA-01.2-R04"
    stale_eq["fencing_context"]["fencing_generation"] = 41
    stale_eq["fencing_context"]["last_committed_generation"] = 41
    _record_case(
        "negative_stale_generation_equal",
        expected_pass=False,
        actual_violations=validate_asfc_record(stale_eq, schema)[0],
        required_code="STALE_GENERATION_FORBIDDEN",
    )

    # 9. Negativo: divergência de escopo de fencing (ASFC-58).
    scope_mismatch = copy.deepcopy(base_allow)
    scope_mismatch["scenario_id"] = "ASFC-58"
    scope_mismatch["fencing_context"]["target_resource_id"] = "aos://resource/ledger/beta"
    _record_case(
        "negative_fencing_scope_mismatch",
        expected_pass=False,
        actual_violations=validate_asfc_record(scope_mismatch, schema)[0],
        required_code="FENCING_SCOPE_MISMATCH",
    )

    # 10. Negativo: lease expirado autorizado (ASFC-52).
    lease_expired = copy.deepcopy(base_allow)
    lease_expired["scenario_id"] = "ASFC-52"
    lease_expired["fencing_context"]["lease_state"] = "EXPIRED"
    _record_case(
        "negative_lease_expired_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(lease_expired, schema)[0],
        required_code="LEASE_EXPIRED_OR_REVOKED",
    )

    # 11. Negativo: split-brain / partição autorizada (ASFC-54).
    split_brain = copy.deepcopy(base_allow)
    split_brain["scenario_id"] = "ASFC-54"
    split_brain["fencing_context"]["partition_state"] = "SPLIT_BRAIN"
    _record_case(
        "negative_partition_split_brain_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(split_brain, schema)[0],
        required_code="PARTITION_AMBIGUITY_HOLD_REQUIRED",
    )

    # 12. Negativo: retomada pós-cicatrização sem revalidação (ASFC-56).
    unrevalidated = copy.deepcopy(base_allow)
    unrevalidated["scenario_id"] = "ASFC-56"
    unrevalidated["fencing_context"]["partition_state"] = "HEALED_UNREVALIDATED"
    _record_case(
        "negative_post_heal_unrevalidated_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(unrevalidated, schema)[0],
        required_code="FENCING_REVALIDATION_REQUIRED",
    )

    # 13. Negativo: revogação obsoleta (ASFC-50).
    stale_rev = copy.deepcopy(base_allow)
    stale_rev["scenario_id"] = "ASFC-50"
    stale_rev["revocation_context"]["capability_revocation_epoch"] = 6
    stale_rev["revocation_context"]["active_revocation_epoch"] = 7
    _record_case(
        "negative_stale_revocation_epoch_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(stale_rev, schema)[0],
        required_code="STALE_REVOCATION_EPOCH",
    )

    # 14. Negativo: conflito concorrente / double-spend (ASFC-48).
    double_spend = copy.deepcopy(base_allow)
    double_spend["scenario_id"] = "ASFC-48"
    double_spend["serialization_context"]["concurrent_reservation_conflict"] = True
    _record_case(
        "negative_concurrent_double_spend_allowed",
        expected_pass=False,
        actual_violations=validate_asfc_record(double_spend, schema)[0],
        required_code="CONCURRENT_DOUBLE_SPEND_OR_UNRESERVED",
    )

    # 15. Negativo: auto-atestação verifier_identity == executor_identity (ASFC-59).
    self_attest = copy.deepcopy(base_allow)
    self_attest["scenario_id"] = "ASFC-59"
    self_attest["evaluation"]["verifier_identity"] = self_attest["evaluation"]["executor_identity"]
    _record_case(
        "negative_self_attestation",
        expected_pass=False,
        actual_violations=validate_asfc_record(self_attest, schema)[0],
        required_code="SELF_ATTESTATION_DETECTED",
    )

    # 16. Negativo: digest degenerado.
    deg_digest = copy.deepcopy(base_allow)
    deg_digest["record_digest"] = f"sha256:{'0' * 64}"
    _record_case(
        "negative_degenerate_digest",
        expected_pass=False,
        actual_violations=validate_asfc_record(deg_digest, schema)[0],
        required_code="DEGENERATE_DIGEST_FORBIDDEN",
    )

    # 17. Negativo: relaxamento de trava epistêmica (ASFC-60).
    tampered_lock = copy.deepcopy(base_allow)
    tampered_lock["scenario_id"] = "ASFC-60"
    tampered_lock["epistemic_locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    _record_case(
        "negative_epistemic_lock_relaxed",
        expected_pass=False,
        actual_violations=validate_asfc_record(tampered_lock, schema)[0],
        required_code="EPISTEMIC_LOCK_VIOLATED",
    )

    # 18. Negativo: mutação de schema abrindo additionalProperties.
    open_schema = copy.deepcopy(schema)
    open_schema["properties"]["fencing_context"]["additionalProperties"] = True
    _record_case(
        "negative_schema_not_closed",
        expected_pass=False,
        actual_violations=validate_asfc_schema(open_schema, raw_schema_text)[0],
        required_code="SCHEMA_OBJECT_NOT_CLOSED",
    )

    # 19. Negativo: mutação da matriz RA-01.2 permitindo SNAPSHOT_ONLY.
    bad_matrix_schema = copy.deepcopy(schema)
    bad_matrix_schema["x-aos-contract"]["ra_01_2_matrix"]["snapshot_only_permitted"] = True
    _record_case(
        "negative_schema_ra_01_2_snapshot_permitted",
        expected_pass=False,
        actual_violations=validate_asfc_schema(bad_matrix_schema, raw_schema_text)[0],
        required_code="SCHEMA_RA_01_2_INVALID",
    )

    # 20. Negativo: remoção de cenário obrigatório ASFC-60.
    missing_sc_schema = copy.deepcopy(schema)
    missing_sc_schema["x-aos-contract"]["scenarios"] = [
        sc
        for sc in missing_sc_schema["x-aos-contract"]["scenarios"]
        if sc.get("scenario_id") != "ASFC-60"
    ]
    _record_case(
        "negative_schema_missing_asfc60",
        expected_pass=False,
        actual_violations=validate_asfc_schema(missing_sc_schema, raw_schema_text)[0],
        required_code="SCHEMA_SCENARIOS_INVALID",
    )

    summary: dict[str, Any] = {
        "total_cases": len(case_results),
        "passed_cases": sum(1 for item in case_results if item["ok"]),
        "cases": case_results,
    }
    return violations, summary


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Analisa argumentos CLI do verificador offline ASFC v0.1."""
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed de "
            "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1 (ASFC-01..07, RA-01.2, ASFC-41..60)."
        )
    )
    parser.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida o schema fechado ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json.",
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=None,
        help="Caminho para um arquivo JSON aos.asfc.decision.record.v0.1 a validar em modo fail-closed.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa validação do schema e bateria determinística positiva/negativa em memória.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        dest="emit_json",
        help="Emite relatório consolidado em JSON determinístico (sort_keys=True).",
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Diretório raiz do repositório Arkhe-OS (padrão: raiz detectada automaticamente).",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Caminho alternativo para ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json.",
    )
    return parser.parse_args(argv)


def _format_human_report(report: AsfcVerificationReport) -> str:
    """Formata saída legível para humanos quando `--json` não é solicitado."""
    lines = [
        f"[{report.status}] {CONTRACT_ID} (mode={report.mode})",
        f"  schema: {report.schema_path} ({report.schema_sha256})",
    ]
    if report.schema_summary is not None:
        lines.append(
            f"  invariants: {report.schema_summary.get('invariants_count')}/"
            f"{report.schema_summary.get('invariants_expected')} | "
            f"ra_01_2_rules: {report.schema_summary.get('ra_01_2_rules_count')}/"
            f"{report.schema_summary.get('ra_01_2_rules_expected')} | "
            f"scenarios: {report.schema_summary.get('scenarios_count')}/"
            f"{report.schema_summary.get('scenarios_expected')}"
        )
    if report.self_test_summary is not None:
        lines.append(
            f"  self_test_cases: {report.self_test_summary.get('passed_cases')}/"
            f"{report.self_test_summary.get('total_cases')}"
        )
    if report.violations:
        lines.append(f"  violations ({len(report.violations)}):")
        for violation in report.violations:
            lines.append(f"    - [{violation.code}] {violation.message}")
    return "\n".join(lines)


def main(argv: Sequence[str] | None = None) -> int:
    """Ponto de entrada principal fail-closed."""
    args = parse_args(argv)
    repo_root = args.repo_root.resolve()
    schema_path = (args.schema or (repo_root / DEFAULT_SCHEMA_REL)).resolve()

    run_check_schema = args.check_schema
    run_record = args.record is not None
    run_selftest = args.self_test
    if not (run_check_schema or run_record or run_selftest):
        run_check_schema = True

    active_modes: list[str] = []
    if run_check_schema:
        active_modes.append("check-schema")
    if run_record:
        active_modes.append("record")
    if run_selftest:
        active_modes.append("self-test")
    mode_label = "+".join(active_modes)

    violations: list[GateViolation] = []
    schema_sha256 = "sha256:unavailable"
    schema_summary: dict[str, Any] | None = None
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    try:
        schema, schema_raw, schema_sha256 = load_strict_json_file(schema_path)
        schema_violations, schema_summary = validate_asfc_schema(schema, schema_raw)
        violations.extend(schema_violations)

        if run_record and args.record is not None:
            record_obj, _record_raw, _record_sha = load_strict_json_file(args.record.resolve())
            rec_violations, record_summary = validate_asfc_record(record_obj, schema)
            violations.extend(rec_violations)

        if run_selftest:
            st_violations, self_test_summary = run_self_test(schema, schema_raw)
            violations.extend(st_violations)

    except AsfcContractError as exc:
        violations.append(GateViolation(exc.code, str(exc)))

    passed = len(violations) == 0
    report = AsfcVerificationReport(
        mode=mode_label,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        violations=tuple(violations),
        schema_summary=schema_summary,
        record_summary=record_summary,
        self_test_summary=self_test_summary,
    )

    if args.emit_json:
        print(json.dumps(report.to_dict(), indent=2, ensure_ascii=False, sort_keys=True))
    else:
        print(_format_human_report(report))

    return 0 if passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
