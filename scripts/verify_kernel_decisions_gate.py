#!/usr/bin/env python3
"""Verificador CLI offline fail-closed do portão de deliberação de kernel (D01–D15).

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-register`: valida o fechamento Draft 2020-12 (`additionalProperties: false`
   recursivo) do schema `docs/contracts/ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json`
   e a integridade do registro `docs/contracts/kernel-open-decisions-register-v0.1.json`
   (15 decisões `D01–D15` em `PENDING`, cobertura 1:1 de `ADR-KSB-001..015`, `KSB-B01..B15`
   e `AK-PD-01..15`, e preservação das travas pré-implementação).
2. `--record <path>`: valida um `KernelDecisionRecord` contra o schema Draft 2020-12 e
   impõe invariantes semânticos fail-closed:
   - paridade exata da 4-tupla `(decision_id, adr_id, blocker_id, platform_decision_id)`;
   - `alternatives_evaluated` com >= 2 alternativas distintas;
   - `technical_justification` não vazia;
   - `residual_risks` restritos a `RR01..RR12` sem duplicatas;
   - `evidence_refs` restritos a `KDOC-01..16` / `KSB-EV-01..18` com `^sha256:[0-9a-f]{64}$`
     e rejeição de digests degenerados (`0*64`, `f*64`);
   - separação estrita `approver_identity != proposer_identity` (`principal_id` e `key_id`);
   - `initial_status == "PENDING"`;
   - rejeição fail-closed de qualquer remoção ou relaxamento de
     `IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`,
     `BUILD = NOT_AUTHORIZED`, `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` ou
     `FREEZE = NOT_AUTHORIZED` enquanto qualquer decisão `D01–D15` permanecer `PENDING`.
3. `--self-test`: executa `--check-register` no repositório alvo e uma suíte determinística
   em memória com casos positivos e negativos (mutações de schema, auto-aprovação, travas,
   digests, riscos residuais e registro).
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
DEFAULT_SCHEMA_REL = Path("docs/contracts/ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json")
DEFAULT_REGISTER_REL = Path("docs/contracts/kernel-open-decisions-register-v0.1.json")

CONTRACT_ID = "ARKHE-OS-KERNEL-DECISION-RECORD-v0.1"
RECORD_SCHEMA_VERSION = "aos.kernel.decision.record.v0.1"
REGISTER_SCHEMA_VERSION = "aos.kernel.open.decisions.register.v0.1"
REPORT_SCHEMA_VERSION = "aos.kernel.decisions.gate.report.v0.1"
CANONICAL_SUBSTRATE = "ARKHE-OS / LINUX-KERNEL-SUBSTRATE"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

EXPECTED_DECISION_IDS: tuple[str, ...] = tuple(f"D{i:02d}" for i in range(1, 16))
EXPECTED_ADR_IDS: tuple[str, ...] = tuple(f"ADR-KSB-{i:03d}" for i in range(1, 16))
EXPECTED_BLOCKER_IDS: tuple[str, ...] = tuple(f"KSB-B{i:02d}" for i in range(1, 16))
EXPECTED_PLATFORM_DECISION_IDS: tuple[str, ...] = tuple(f"AK-PD-{i:02d}" for i in range(1, 16))
ALLOWED_RESIDUAL_RISKS: frozenset[str] = frozenset(f"RR{i:02d}" for i in range(1, 13))

EVIDENCE_REF_RE = re.compile(r"^(?:KDOC-(?:0[1-9]|1[0-6])|KSB-EV-(?:0[1-9]|1[0-8]))$")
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

REQUIRED_RECORD_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "BUILD": "NOT_AUTHORIZED",
    "HARDWARE_PCR_TRUST_ANCHORS": "NOT_SELECTED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "PRODUCTION_CONFIG = NOT_GENERATED",
    "BUILD = NOT_AUTHORIZED",
    "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED",
    "FREEZE = NOT_AUTHORIZED",
)

REQUIRED_REGISTER_LOCKS: dict[str, str] = {
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "PRODUCTION_CONFIG": "NOT_GENERATED",
    "BUILD": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}

REQUIRED_REGISTER_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = NOT_AUTHORIZED",
    "PRODUCTION_CONFIG = NOT_GENERATED",
    "BUILD = NOT_AUTHORIZED",
    "FREEZE = NOT_AUTHORIZED",
)

FORBIDDEN_PROMOTED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = AUTHORIZED",
    "PRODUCTION_CONFIG = GENERATED",
    "BUILD = AUTHORIZED",
    "HARDWARE/PCR/TRUST_ANCHORS = SELECTED",
    "FREEZE = AUTHORIZED",
)

REQUIRED_SCHEMA_FIELDS: tuple[str, ...] = (
    "decision_id",
    "adr_id",
    "blocker_id",
    "platform_decision_id",
    "initial_status",
    "status",
    "alternatives_evaluated",
    "technical_justification",
    "residual_risks",
    "evidence_refs",
    "proposer_identity",
    "approver_identity",
    "pre_implementation_locks",
    "lock_tokens",
)


class KernelDecisionsGateError(ValueError):
    """Erro fail-closed lançado em violações de leitura JSON, schema ou invariantes."""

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
class GateReport:
    """Relatório consolidado e determinístico do verificador de decisões de kernel."""

    mode: str
    passed: bool
    status: str
    schema_path: str
    schema_sha256: str
    register_path: str
    register_sha256: str
    violations: tuple[GateViolation, ...]
    register_summary: dict[str, Any] | None = None
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "contract_id": CONTRACT_ID,
            "mode": self.mode,
            "passed": self.passed,
            "register_path": self.register_path,
            "register_sha256": self.register_sha256,
            "required_lock_tokens": list(REQUIRED_LOCK_TOKENS),
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": REPORT_SCHEMA_VERSION,
            "status": self.status,
            "substrate": CANONICAL_SUBSTRATE,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.register_summary is not None:
            payload["register_summary"] = self.register_summary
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
            raise KernelDecisionsGateError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise KernelDecisionsGateError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito sem chaves duplicadas nem NaN/Infinity."""
    if not raw_text.strip():
        raise KernelDecisionsGateError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise KernelDecisionsGateError(
            "JSON_INVALID", f"JSON inválido em {source_label}: {exc}"
        ) from exc

    if not isinstance(parsed, dict):
        raise KernelDecisionsGateError(
            "JSON_ROOT_NOT_OBJECT",
            f"raiz JSON deve ser um objeto em {source_label}",
        )
    return parsed


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str, str]:
    """Lê arquivo JSON UTF-8 sem BOM e retorna `(objeto, texto_bruto, sha256:<hex>)`."""
    if not path.is_file():
        raise KernelDecisionsGateError(
            "MISSING_ARTIFACT",
            f"artefato JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise KernelDecisionsGateError(
            "IO_READ_ERROR",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise KernelDecisionsGateError(
            "UTF8_BOM_FORBIDDEN",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise KernelDecisionsGateError(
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


def validate_decision_record_schema(schema: dict[str, Any]) -> list[GateViolation]:
    """Valida em modo fail-closed o schema Draft 2020-12 do Kernel Decision Record."""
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

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        violations.append(
            GateViolation(
                "SCHEMA_METADATA_MISSING",
                "bloco normativo 'x-arkhe-contract' ausente no schema",
            )
        )
    else:
        if meta.get("contract_id") != CONTRACT_ID:
            violations.append(
                GateViolation(
                    "SCHEMA_CONTRACT_ID_MISMATCH",
                    f"x-arkhe-contract.contract_id inválido: {meta.get('contract_id')!r}",
                )
            )
        if meta.get("substrate") != CANONICAL_SUBSTRATE:
            violations.append(
                GateViolation(
                    "SCHEMA_SUBSTRATE_MISMATCH",
                    f"x-arkhe-contract.substrate inválido: {meta.get('substrate')!r}",
                )
            )
        promo = meta.get("promotion_rules")
        if not isinstance(promo, dict):
            violations.append(
                GateViolation(
                    "SCHEMA_PROMOTION_RULES_MISSING",
                    "bloco 'x-arkhe-contract.promotion_rules' ausente no schema",
                )
            )
        else:
            if promo.get("initial_status_required") != "PENDING":
                violations.append(
                    GateViolation(
                        "SCHEMA_INITIAL_STATUS_RULE_INVALID",
                        "promotion_rules.initial_status_required deve ser 'PENDING'",
                    )
                )
            if promo.get("independent_approval_rule") != "approver_identity != proposer_identity":
                violations.append(
                    GateViolation(
                        "SCHEMA_APPROVER_RULE_INVALID",
                        "promotion_rules.independent_approval_rule deve exigir approver_identity != proposer_identity",
                    )
                )
            declared_tokens = promo.get("required_lock_tokens_while_any_pending")
            if not isinstance(declared_tokens, list):
                violations.append(
                    GateViolation(
                        "SCHEMA_LOCK_TOKENS_MISSING",
                        "promotion_rules.required_lock_tokens_while_any_pending ausente",
                    )
                )
            else:
                for token in REQUIRED_LOCK_TOKENS:
                    if token not in declared_tokens:
                        violations.append(
                            GateViolation(
                                "SCHEMA_LOCK_TOKEN_MISSING",
                                f"trava obrigatória ausente em promotion_rules: {token}",
                            )
                        )

    return violations


def validate_open_decisions_register(
    register: dict[str, Any],
    raw_register_text: str,
    *,
    require_all_pending: bool = True,
) -> tuple[list[GateViolation], dict[str, tuple[str, str, str]], dict[str, Any]]:
    """Valida o registro consolidado D01–D15 e retorna `(violações, mapa_4_tuplas, resumo)`."""
    violations: list[GateViolation] = []
    tuple_map: dict[str, tuple[str, str, str]] = {}

    if register.get("schema_version") != REGISTER_SCHEMA_VERSION:
        violations.append(
            GateViolation(
                "REGISTER_SCHEMA_VERSION_INVALID",
                f"schema_version do registro inválido: {register.get('schema_version')!r}",
            )
        )
    if register.get("substrate") != CANONICAL_SUBSTRATE:
        violations.append(
            GateViolation(
                "REGISTER_SUBSTRATE_INVALID",
                f"substrate do registro inválido: {register.get('substrate')!r}",
            )
        )

    for forbidden in FORBIDDEN_PROMOTED_LOCK_TOKENS:
        if forbidden in raw_register_text:
            violations.append(
                GateViolation(
                    "FORBIDDEN_LOCK_PROMOTION",
                    f"token de trava promovido proibido encontrado no registro: {forbidden}",
                )
            )

    decisions = register.get("decisions")
    if not isinstance(decisions, list) or len(decisions) != 15:
        violations.append(
            GateViolation(
                "REGISTER_DECISION_COUNT_INVALID",
                "registro deve conter exatamente 15 decisões (D01–D15)",
            )
        )
        decisions = []

    seen_decisions: list[str] = []
    seen_adrs: list[str] = []
    seen_blockers: list[str] = []
    seen_platform_decisions: list[str] = []
    pending_decisions: list[str] = []

    for idx, entry in enumerate(decisions):
        if not isinstance(entry, dict):
            violations.append(
                GateViolation(
                    "REGISTER_ENTRY_INVALID",
                    f"entrada decisions[{idx}] deve ser objeto JSON",
                )
            )
            continue

        dec_id = entry.get("decision_id")
        adr_id = entry.get("adr_id")
        blk_id = entry.get("blocker_id")
        pd_id = entry.get("platform_decision_id")
        status = entry.get("status")

        if isinstance(dec_id, str):
            seen_decisions.append(dec_id)
        if isinstance(adr_id, str):
            seen_adrs.append(adr_id)
        if isinstance(blk_id, str):
            seen_blockers.append(blk_id)
        if isinstance(pd_id, str):
            seen_platform_decisions.append(pd_id)

        if (
            isinstance(dec_id, str)
            and isinstance(adr_id, str)
            and isinstance(blk_id, str)
            and isinstance(pd_id, str)
        ):
            tuple_map[dec_id] = (adr_id, blk_id, pd_id)

        if status == "PENDING":
            if isinstance(dec_id, str):
                pending_decisions.append(dec_id)
        elif require_all_pending:
            violations.append(
                GateViolation(
                    "DECISION_NOT_PENDING",
                    f"decisão {dec_id!r} deve permanecer em estado PENDING neste estágio (obtido {status!r})",
                )
            )

    if sorted(seen_decisions) != list(EXPECTED_DECISION_IDS):
        violations.append(
            GateViolation(
                "REGISTER_DECISION_SET_INVALID",
                f"conjunto D01–D15 incompleto ou duplicado no registro: {seen_decisions}",
            )
        )
    if sorted(seen_adrs) != list(EXPECTED_ADR_IDS):
        violations.append(
            GateViolation(
                "REGISTER_ADR_SET_INVALID",
                f"conjunto ADR-KSB-001..015 incompleto ou duplicado no registro: {seen_adrs}",
            )
        )
    if sorted(seen_blockers) != list(EXPECTED_BLOCKER_IDS):
        violations.append(
            GateViolation(
                "REGISTER_BLOCKER_SET_INVALID",
                f"conjunto KSB-B01..B15 incompleto ou duplicado no registro: {seen_blockers}",
            )
        )
    if sorted(seen_platform_decisions) != list(EXPECTED_PLATFORM_DECISION_IDS):
        violations.append(
            GateViolation(
                "REGISTER_PLATFORM_DECISION_SET_INVALID",
                f"conjunto AK-PD-01..15 incompleto ou duplicado no registro: {seen_platform_decisions}",
            )
        )

    any_pending = len(pending_decisions) > 0
    if any_pending or require_all_pending:
        if register.get("hardware_selection_status") != "NOT_SELECTED":
            violations.append(
                GateViolation(
                    "REGISTER_LOCK_VIOLATION",
                    "hardware_selection_status deve permanecer 'NOT_SELECTED' enquanto qualquer D01–D15 estiver PENDING",
                )
            )

        locks = register.get("locks")
        if not isinstance(locks, dict):
            violations.append(
                GateViolation(
                    "REGISTER_LOCK_VIOLATION",
                    "objeto 'locks' ausente no registro de decisões abertas",
                )
            )
        else:
            for lock_key, expected_val in REQUIRED_REGISTER_LOCKS.items():
                if locks.get(lock_key) != expected_val:
                    violations.append(
                        GateViolation(
                            "REGISTER_LOCK_VIOLATION",
                            f"trava obrigatória violada em register.locks.{lock_key}: esperado {expected_val!r}, obtido {locks.get(lock_key)!r}",
                        )
                    )

        lock_tokens = register.get("lock_tokens")
        if not isinstance(lock_tokens, list):
            violations.append(
                GateViolation(
                    "REGISTER_LOCK_VIOLATION",
                    "lista 'lock_tokens' ausente no registro de decisões abertas",
                )
            )
        else:
            for token in REQUIRED_REGISTER_LOCK_TOKENS:
                if token not in lock_tokens:
                    violations.append(
                        GateViolation(
                            "REGISTER_LOCK_VIOLATION",
                            f"token de trava obrigatório ausente em register.lock_tokens: {token}",
                        )
                    )

    summary: dict[str, Any] = {
        "decision_count": len(decisions),
        "pending_count": len(pending_decisions),
        "pending_decisions": sorted(pending_decisions),
        "hardware_selection_status": register.get("hardware_selection_status"),
        "locks_intact": not any(v.code == "REGISTER_LOCK_VIOLATION" for v in violations),
    }
    return violations, tuple_map, summary


def validate_decision_record(
    record: dict[str, Any],
    schema: dict[str, Any],
    register_tuple_map: dict[str, tuple[str, str, str]],
    *,
    any_register_decision_pending: bool,
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Valida estrutural e semanticamente um KernelDecisionRecord em modo fail-closed."""
    violations: list[GateViolation] = []

    validator = Draft202012Validator(schema, format_checker=_build_strict_format_checker())
    schema_errors = sorted(
        validator.iter_errors(record),
        key=lambda err: (list(err.absolute_path), err.message),
    )
    for err in schema_errors:
        loc = ".".join(str(part) for part in err.absolute_path) or "$"
        violations.append(
            GateViolation(
                "SCHEMA_VALIDATION_FAILED",
                f"{loc}: {err.message}",
            )
        )

    dec_id = record.get("decision_id")
    adr_id = record.get("adr_id")
    blk_id = record.get("blocker_id")
    pd_id = record.get("platform_decision_id")

    if isinstance(dec_id, str) and dec_id in register_tuple_map:
        expected_adr, expected_blk, expected_pd = register_tuple_map[dec_id]
        if (adr_id, blk_id, pd_id) != (expected_adr, expected_blk, expected_pd):
            violations.append(
                GateViolation(
                    "REGISTER_TUPLE_MISMATCH",
                    f"4-tupla divergente do registro canônico para {dec_id}: "
                    f"esperado ({expected_adr}, {expected_blk}, {expected_pd}), "
                    f"obtido ({adr_id}, {blk_id}, {pd_id})",
                )
            )
    else:
        violations.append(
            GateViolation(
                "UNKNOWN_DECISION_ID",
                f"decision_id não reconhecido no registro canônico D01–D15: {dec_id!r}",
            )
        )

    if record.get("initial_status") != "PENDING":
        violations.append(
            GateViolation(
                "INVALID_INITIAL_STATUS",
                f"initial_status obrigatório deve ser 'PENDING', obtido {record.get('initial_status')!r}",
            )
        )

    justification = record.get("technical_justification")
    if not isinstance(justification, str) or len(justification.strip()) < 20:
        violations.append(
            GateViolation(
                "INVALID_TECHNICAL_JUSTIFICATION",
                "technical_justification deve conter ao menos 20 caracteres úteis",
            )
        )

    alternatives = record.get("alternatives_evaluated")
    alt_ids: list[str] = []
    selected_verdicts: list[str] = []
    if not isinstance(alternatives, list) or len(alternatives) < 2:
        violations.append(
            GateViolation(
                "INSUFFICIENT_ALTERNATIVES",
                "alternatives_evaluated deve declarar ao menos 2 alternativas técnicas",
            )
        )
    else:
        seen_alt_ids: set[str] = set()
        for idx, alt in enumerate(alternatives):
            if not isinstance(alt, dict):
                violations.append(
                    GateViolation(
                        "INVALID_ALTERNATIVE_ENTRY",
                        f"alternatives_evaluated[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            alt_id = alt.get("alternative_id")
            if isinstance(alt_id, str):
                if alt_id in seen_alt_ids:
                    violations.append(
                        GateViolation(
                            "DUPLICATE_ALTERNATIVE_ID",
                            f"alternative_id duplicado em alternatives_evaluated: {alt_id!r}",
                        )
                    )
                seen_alt_ids.add(alt_id)
                alt_ids.append(alt_id)
                if alt.get("verdict") == "SELECTED":
                    selected_verdicts.append(alt_id)

    status = record.get("status")
    selected_alt_id = record.get("selected_alternative_id")
    if status == "APPROVED":
        if not isinstance(selected_alt_id, str) or selected_alt_id not in alt_ids:
            violations.append(
                GateViolation(
                    "SELECTED_ALTERNATIVE_NOT_EVALUATED",
                    f"selected_alternative_id {selected_alt_id!r} não corresponde a nenhuma alternativa em alternatives_evaluated",
                )
            )
        elif selected_verdicts != [selected_alt_id]:
            violations.append(
                GateViolation(
                    "SELECTED_ALTERNATIVE_VERDICT_MISMATCH",
                    f"status APPROVED exige exatamente uma alternativa com verdict=SELECTED igual a {selected_alt_id!r}, obtido {selected_verdicts}",
                )
            )
    elif status == "PENDING" and selected_verdicts:
        violations.append(
            GateViolation(
                "PENDING_WITH_SELECTED_ALTERNATIVE",
                f"registro em status PENDING não pode marcar alternativa como SELECTED: {selected_verdicts}",
            )
        )

    residual_risks = record.get("residual_risks")
    seen_risk_ids: set[str] = set()
    if not isinstance(residual_risks, list) or len(residual_risks) < 1:
        violations.append(
            GateViolation(
                "MISSING_RESIDUAL_RISKS",
                "residual_risks deve listar ao menos um risco residual em RR01..RR12",
            )
        )
    else:
        for idx, risk_entry in enumerate(residual_risks):
            if not isinstance(risk_entry, dict):
                violations.append(
                    GateViolation(
                        "INVALID_RESIDUAL_RISK",
                        f"residual_risks[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            risk_id = risk_entry.get("risk_id")
            if not isinstance(risk_id, str) or risk_id not in ALLOWED_RESIDUAL_RISKS:
                violations.append(
                    GateViolation(
                        "INVALID_RESIDUAL_RISK_ID",
                        f"residual_risks[{idx}].risk_id fora do conjunto normativo RR01..RR12: {risk_id!r}",
                    )
                )
            elif risk_id in seen_risk_ids:
                violations.append(
                    GateViolation(
                        "DUPLICATE_RESIDUAL_RISK_ID",
                        f"risk_id duplicado em residual_risks: {risk_id!r}",
                    )
                )
            else:
                seen_risk_ids.add(risk_id)

    evidence_refs = record.get("evidence_refs")
    seen_evidence_keys: set[tuple[str, str]] = set()
    if not isinstance(evidence_refs, list) or len(evidence_refs) < 1:
        violations.append(
            GateViolation(
                "MISSING_EVIDENCE_REFS",
                "evidence_refs deve listar ao menos uma evidência KDOC-01..16 ou KSB-EV-01..18",
            )
        )
    else:
        for idx, ev in enumerate(evidence_refs):
            if not isinstance(ev, dict):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_ENTRY",
                        f"evidence_refs[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            ref_id = ev.get("ref_id")
            art_path = ev.get("artifact_path")
            digest = ev.get("sha256")
            if not isinstance(ref_id, str) or not EVIDENCE_REF_RE.fullmatch(ref_id):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_REF_ID",
                        f"evidence_refs[{idx}].ref_id deve pertencer a KDOC-01..16 ou KSB-EV-01..18: {ref_id!r}",
                    )
                )
            if not isinstance(digest, str) or not SHA256_PREFIXED_RE.fullmatch(digest):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_DIGEST",
                        f"evidence_refs[{idx}].sha256 deve casar ^sha256:[0-9a-f]{{64}}$: {digest!r}",
                    )
                )
            elif digest in DEGENERATE_SHA256_DIGESTS:
                violations.append(
                    GateViolation(
                        "DEGENERATE_EVIDENCE_DIGEST",
                        f"evidence_refs[{idx}].sha256 rejeitado por ser digest degenerado: {digest}",
                    )
                )
            if isinstance(ref_id, str) and isinstance(art_path, str):
                ev_key = (ref_id, art_path)
                if ev_key in seen_evidence_keys:
                    violations.append(
                        GateViolation(
                            "DUPLICATE_EVIDENCE_REF",
                            f"evidência duplicada em evidence_refs: {ev_key!r}",
                        )
                    )
                seen_evidence_keys.add(ev_key)

    proposer = record.get("proposer_identity")
    approver = record.get("approver_identity")
    if isinstance(proposer, dict) and isinstance(approver, dict):
        prop_pid = str(proposer.get("principal_id", "")).strip().lower()
        appr_pid = str(approver.get("principal_id", "")).strip().lower()
        prop_kid = str(proposer.get("key_id", "")).strip().lower()
        appr_kid = str(approver.get("key_id", "")).strip().lower()
        if prop_pid and prop_pid == appr_pid:
            violations.append(
                GateViolation(
                    "SELF_APPROVAL_DETECTED",
                    f"approver_identity.principal_id deve diferir de proposer_identity.principal_id ({prop_pid!r})",
                )
            )
        if prop_kid and prop_kid == appr_kid:
            violations.append(
                GateViolation(
                    "SELF_APPROVAL_DETECTED",
                    f"approver_identity.key_id deve diferir de proposer_identity.key_id ({prop_kid!r})",
                )
            )

    locks_must_hold = any_register_decision_pending or status != "APPROVED"
    if locks_must_hold:
        rec_locks = record.get("pre_implementation_locks")
        if not isinstance(rec_locks, dict):
            violations.append(
                GateViolation(
                    "PREMATURE_LOCK_RELAXATION",
                    "pre_implementation_locks ausente enquanto decisões D01–D15 permanecem PENDING",
                )
            )
        else:
            for lock_key, expected_val in REQUIRED_RECORD_LOCKS.items():
                actual_val = rec_locks.get(lock_key)
                if actual_val != expected_val:
                    violations.append(
                        GateViolation(
                            "PREMATURE_LOCK_RELAXATION",
                            f"trava {lock_key} não pode ser removida ou promovida enquanto qualquer D01–D15 permanecer PENDING "
                            f"(esperado {expected_val!r}, obtido {actual_val!r})",
                        )
                    )

        rec_lock_tokens = record.get("lock_tokens")
        if not isinstance(rec_lock_tokens, list):
            violations.append(
                GateViolation(
                    "PREMATURE_LOCK_RELAXATION",
                    "lock_tokens ausente enquanto decisões D01–D15 permanecem PENDING",
                )
            )
        else:
            for req_token in REQUIRED_LOCK_TOKENS:
                if req_token not in rec_lock_tokens:
                    violations.append(
                        GateViolation(
                            "PREMATURE_LOCK_RELAXATION",
                            f"token de trava obrigatório removido enquanto D01–D15 permanece PENDING: {req_token}",
                        )
                    )
            for bad_token in FORBIDDEN_PROMOTED_LOCK_TOKENS:
                if bad_token in rec_lock_tokens:
                    violations.append(
                        GateViolation(
                            "PREMATURE_LOCK_RELAXATION",
                            f"token de trava promovido proibido em lock_tokens: {bad_token}",
                        )
                    )

        if isinstance(justification, str):
            for bad_token in FORBIDDEN_PROMOTED_LOCK_TOKENS:
                if bad_token in justification:
                    violations.append(
                        GateViolation(
                            "PREMATURE_LOCK_RELAXATION",
                            f"alegação de trava promovida proibida em technical_justification: {bad_token}",
                        )
                    )

    summary: dict[str, Any] = {
        "decision_id": dec_id,
        "adr_id": adr_id,
        "blocker_id": blk_id,
        "platform_decision_id": pd_id,
        "status": status,
        "alternatives_count": len(alternatives) if isinstance(alternatives, list) else 0,
        "residual_risks_count": len(seen_risk_ids),
        "evidence_refs_count": len(evidence_refs) if isinstance(evidence_refs, list) else 0,
        "locks_enforced": locks_must_hold,
    }
    return violations, summary


def build_synthetic_valid_record(*, status: str = "PENDING") -> dict[str, Any]:
    """Constrói um registro sintético em memória para o autoteste determinístico."""
    is_approved = status == "APPROVED"
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "substrate": CANONICAL_SUBSTRATE,
        "decision_id": "D01",
        "adr_id": "ADR-KSB-001",
        "blocker_id": "KSB-B01",
        "platform_decision_id": "AK-PD-02",
        "initial_status": "PENDING",
        "status": status,
        "selected_alternative_id": "ALT-01" if is_approved else None,
        "alternatives_evaluated": [
            {
                "alternative_id": "ALT-01",
                "summary": "Perfil primário x86_64 com Intel VT-d / AMD-Vi e dTPM 2.0 sob AOS-HW-REF-001.",
                "pros": [
                    "Alinhamento direto ao perfil de referência AOS-HW-REF-001",
                    "Disponibilidade madura de IOMMU estrito e TPM 2.0 discreto",
                ],
                "cons": [
                    "Restringe homologação inicial v0.1 a plataformas x86_64",
                ],
                "verdict": "SELECTED" if is_approved else "UNDER_REVIEW",
            },
            {
                "alternative_id": "ALT-02",
                "summary": "Perfil dual x86_64 + aarch64 com ARM SMMU e requisitos SMAP/SMEP/PAN/PAC.",
                "pros": [
                    "Amplia cobertura arquitetural desde o primeiro ciclo de qualificação",
                ],
                "cons": [
                    "Duplica matriz de hardware físico, firmware e testes V4–V5",
                ],
                "verdict": "REJECTED" if is_approved else "UNDER_REVIEW",
            },
        ],
        "technical_justification": (
            "Registro sintético de deliberação pré-implementação para D01/ADR-KSB-001 "
            "preservando todas as travas de não-autorização até o fechamento integral de D01–D15."
        ),
        "residual_risks": [
            {
                "risk_id": "RR02",
                "rationale": "Variações de microarquitetura e firmware fora da matriz homologada podem abrir lacunas de isolamento.",
                "mitigation": "Exigir qualificação física em AOS-HW-REF-001 nos níveis V4–V5 antes de qualquer autorização.",
            },
            {
                "risk_id": "RR03",
                "rationale": "Dependência de firmware UEFI/TPM proprietário na raiz inicial de medição.",
                "mitigation": "Validar cadeia de boot medida (KDOC-06/KDOC-07) e cerimônia de chaves independente.",
            },
        ],
        "evidence_refs": [
            {
                "ref_id": "KDOC-14",
                "artifact_path": "docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md",
                "sha256": f"sha256:{'a' * 64}",
            },
            {
                "ref_id": "KSB-EV-03",
                "artifact_path": "docs/contracts/kernel-security-baseline-v0.1.json",
                "sha256": f"sha256:{'b' * 64}",
            },
        ],
        "proposer_identity": {
            "principal_id": "arkhe:proposer:kernel-architecture-wg",
            "role": "Grupo de Trabalho de Arquitetura de Substrato de Kernel",
            "key_id": "ed25519:proposer-wg-key-01",
        },
        "approver_identity": {
            "principal_id": "arkhe:approver:hardware-trust-committee",
            "role": "Comitê de Arquitetura de Hardware e Trust Kernel (Arkhe-OS)",
            "key_id": "ed25519:approver-committee-key-02",
        },
        "pre_implementation_locks": dict(REQUIRED_RECORD_LOCKS),
        "lock_tokens": list(REQUIRED_LOCK_TOKENS),
        "created_at_utc": "2027-01-01T00:00:00Z",
        "decision_recorded_at_utc": "2027-01-01T01:00:00Z" if is_approved else None,
    }


def run_self_test(
    schema: dict[str, Any],
    register: dict[str, Any],
    raw_register_text: str,
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Executa bateria determinística em memória de casos positivos e negativos (sem assert)."""
    violations: list[GateViolation] = []
    case_results: list[dict[str, Any]] = []

    schema_violations = validate_decision_record_schema(schema)
    reg_violations, tuple_map, reg_summary = validate_open_decisions_register(
        register, raw_register_text, require_all_pending=True
    )
    violations.extend(schema_violations)
    violations.extend(reg_violations)

    def _record_case(
        case_id: str,
        *,
        expected_pass: bool,
        actual_violations: list[GateViolation],
        required_code: str | None = None,
    ) -> None:
        actual_pass = len(actual_violations) == 0
        codes = [v.code for v in actual_violations]
        ok = actual_pass == expected_pass and (required_code is None or required_code in codes)
        case_results.append(
            {
                "case_id": case_id,
                "expected_pass": expected_pass,
                "actual_pass": actual_pass,
                "ok": ok,
                "violation_codes": codes,
            }
        )
        if not ok:
            violations.append(
                GateViolation(
                    "SELF_TEST_CASE_FAILED",
                    f"caso de autoteste {case_id!r} falhou: expected_pass={expected_pass}, "
                    f"actual_pass={actual_pass}, required_code={required_code!r}, codes={codes}",
                )
            )

    # 1. Casos positivos sintéticos.
    pending_record = build_synthetic_valid_record(status="PENDING")
    _record_case(
        "positive_pending_record",
        expected_pass=True,
        actual_violations=validate_decision_record(
            pending_record, schema, tuple_map, any_register_decision_pending=True
        )[0],
    )

    approved_record_with_locks = build_synthetic_valid_record(status="APPROVED")
    _record_case(
        "positive_approved_record_preserving_locks",
        expected_pass=True,
        actual_violations=validate_decision_record(
            approved_record_with_locks, schema, tuple_map, any_register_decision_pending=True
        )[0],
    )

    # 2. Negativo: schema com additionalProperties aberto.
    open_schema = copy.deepcopy(schema)
    open_schema["additionalProperties"] = True
    _record_case(
        "negative_schema_open_additional_properties",
        expected_pass=False,
        actual_violations=validate_decision_record_schema(open_schema),
        required_code="SCHEMA_OBJECT_NOT_CLOSED",
    )

    # 3. Negativo: campo desconhecido na raiz do record.
    unknown_field_rec = copy.deepcopy(pending_record)
    unknown_field_rec["unexpected_extension"] = "forbidden"
    _record_case(
        "negative_record_unknown_property",
        expected_pass=False,
        actual_violations=validate_decision_record(
            unknown_field_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SCHEMA_VALIDATION_FAILED",
    )

    # 4. Negativo: auto-aprovação (mesmo principal_id).
    same_principal_rec = copy.deepcopy(pending_record)
    same_principal_rec["approver_identity"]["principal_id"] = same_principal_rec[
        "proposer_identity"
    ]["principal_id"]
    _record_case(
        "negative_self_approval_same_principal",
        expected_pass=False,
        actual_violations=validate_decision_record(
            same_principal_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELF_APPROVAL_DETECTED",
    )

    # 5. Negativo: auto-aprovação (mesmo key_id).
    same_key_rec = copy.deepcopy(pending_record)
    same_key_rec["approver_identity"]["key_id"] = same_key_rec["proposer_identity"]["key_id"]
    _record_case(
        "negative_self_approval_same_key",
        expected_pass=False,
        actual_violations=validate_decision_record(
            same_key_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELF_APPROVAL_DETECTED",
    )

    # 6. Negativo: menos de 2 alternativas avaliadas.
    one_alt_rec = copy.deepcopy(pending_record)
    one_alt_rec["alternatives_evaluated"] = one_alt_rec["alternatives_evaluated"][:1]
    _record_case(
        "negative_single_alternative",
        expected_pass=False,
        actual_violations=validate_decision_record(
            one_alt_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INSUFFICIENT_ALTERNATIVES",
    )

    # 7. Negativo: risco residual fora de RR01..RR12.
    bad_risk_rec = copy.deepcopy(pending_record)
    bad_risk_rec["residual_risks"][0]["risk_id"] = "RR99"
    _record_case(
        "negative_invalid_residual_risk",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_risk_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_RESIDUAL_RISK_ID",
    )

    # 8. Negativo: evidence_ref fora de KDOC-01..16 / KSB-EV-01..18.
    bad_ev_ref_rec = copy.deepcopy(pending_record)
    bad_ev_ref_rec["evidence_refs"][0]["ref_id"] = "KDOC-99"
    _record_case(
        "negative_invalid_evidence_ref_id",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_ev_ref_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_EVIDENCE_REF_ID",
    )

    # 9. Negativo: sha256 inválido em evidence_refs.
    bad_sha_rec = copy.deepcopy(pending_record)
    bad_sha_rec["evidence_refs"][0]["sha256"] = "sha256:INVALID_HEX"
    _record_case(
        "negative_invalid_evidence_sha256",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_sha_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_EVIDENCE_DIGEST",
    )

    # 10. Negativo: sha256 degenerado (todos zeros).
    zero_sha_rec = copy.deepcopy(pending_record)
    zero_sha_rec["evidence_refs"][0]["sha256"] = f"sha256:{'0' * 64}"
    _record_case(
        "negative_degenerate_evidence_sha256",
        expected_pass=False,
        actual_violations=validate_decision_record(
            zero_sha_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="DEGENERATE_EVIDENCE_DIGEST",
    )

    # 11. Negativo: initial_status != PENDING.
    bad_init_rec = copy.deepcopy(pending_record)
    bad_init_rec["initial_status"] = "APPROVED"
    _record_case(
        "negative_non_pending_initial_status",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_init_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_INITIAL_STATUS",
    )

    # 12. Negativo: 4-tupla divergente do registro canônico (D01 com AK-PD-01 em vez de AK-PD-02).
    bad_tuple_rec = copy.deepcopy(pending_record)
    bad_tuple_rec["platform_decision_id"] = "AK-PD-01"
    _record_case(
        "negative_mismatched_register_tuple",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_tuple_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="REGISTER_TUPLE_MISMATCH",
    )

    # 13. Negativo: tentativa de promover ou remover cada uma das 5 travas enquanto D01–D15 está PENDING.
    lock_mutations: tuple[tuple[str, str, str], ...] = (
        ("IMPLEMENTATION", "AUTHORIZED", "IMPLEMENTATION = NOT_AUTHORIZED"),
        ("PRODUCTION_CONFIG", "GENERATED", "PRODUCTION_CONFIG = NOT_GENERATED"),
        ("BUILD", "AUTHORIZED", "BUILD = NOT_AUTHORIZED"),
        ("HARDWARE_PCR_TRUST_ANCHORS", "SELECTED", "HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED"),
        ("FREEZE", "AUTHORIZED", "FREEZE = NOT_AUTHORIZED"),
    )
    for lock_key, bad_value, token_to_remove in lock_mutations:
        mutated_rec = copy.deepcopy(approved_record_with_locks)
        mutated_rec["pre_implementation_locks"][lock_key] = bad_value
        mutated_rec["lock_tokens"] = [
            tok for tok in mutated_rec["lock_tokens"] if tok != token_to_remove
        ]
        _record_case(
            f"negative_lock_relaxed_{lock_key.lower()}",
            expected_pass=False,
            actual_violations=validate_decision_record(
                mutated_rec, schema, tuple_map, any_register_decision_pending=True
            )[0],
            required_code="PREMATURE_LOCK_RELAXATION",
        )

    # 14. Negativo: registro com decisão fora de PENDING.
    mutated_reg_dec = copy.deepcopy(register)
    mutated_reg_dec["decisions"][0]["status"] = "APPROVED"
    _record_case(
        "negative_register_decision_not_pending",
        expected_pass=False,
        actual_violations=validate_open_decisions_register(
            mutated_reg_dec, json.dumps(mutated_reg_dec), require_all_pending=True
        )[0],
        required_code="DECISION_NOT_PENDING",
    )

    # 15. Negativo: registro com trava adulterada.
    mutated_reg_lock = copy.deepcopy(register)
    mutated_reg_lock["locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    _record_case(
        "negative_register_lock_tampered",
        expected_pass=False,
        actual_violations=validate_open_decisions_register(
            mutated_reg_lock, json.dumps(mutated_reg_lock), require_all_pending=True
        )[0],
        required_code="REGISTER_LOCK_VIOLATION",
    )

    summary: dict[str, Any] = {
        "total_cases": len(case_results),
        "passed_cases": sum(1 for item in case_results if item["ok"]),
        "register_summary": reg_summary,
        "cases": case_results,
    }
    return violations, summary


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    """Analisa argumentos CLI do verificador offline."""
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed do portão de deliberação pré-implementação "
            "do substrato de kernel (D01–D15)."
        )
    )
    parser.add_argument(
        "--check-register",
        action="store_true",
        help="Valida o schema fechado e o registro canônico kernel-open-decisions-register-v0.1.json.",
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=None,
        help="Caminho para um arquivo JSON de KernelDecisionRecord a validar em modo fail-closed.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa validação do registro/schema e bateria determinística positiva/negativa em memória.",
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
        help="Caminho alternativo para ARKHE-OS-KERNEL-DECISION-RECORD-v0.1.schema.json.",
    )
    parser.add_argument(
        "--register",
        type=Path,
        default=None,
        help="Caminho alternativo para kernel-open-decisions-register-v0.1.json.",
    )
    return parser.parse_args(argv)


def _format_human_report(report: GateReport) -> str:
    """Formata saída legível para humanos quando `--json` não é solicitado."""
    lines = [
        f"[{report.status}] {CONTRACT_ID} (mode={report.mode})",
        f"  schema:   {report.schema_path} ({report.schema_sha256})",
        f"  register: {report.register_path} ({report.register_sha256})",
    ]
    if report.register_summary is not None:
        lines.append(
            f"  decisions_pending: {report.register_summary.get('pending_count')}/"
            f"{report.register_summary.get('decision_count')}"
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
    register_path = (args.register or (repo_root / DEFAULT_REGISTER_REL)).resolve()

    run_check_register = args.check_register
    run_record = args.record is not None
    run_selftest = args.self_test
    if not (run_check_register or run_record or run_selftest):
        run_check_register = True

    active_modes: list[str] = []
    if run_check_register:
        active_modes.append("check-register")
    if run_record:
        active_modes.append("record")
    if run_selftest:
        active_modes.append("self-test")
    mode_label = "+".join(active_modes)

    violations: list[GateViolation] = []
    schema_sha256 = "sha256:unavailable"
    register_sha256 = "sha256:unavailable"
    register_summary: dict[str, Any] | None = None
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    try:
        schema, _schema_raw, schema_sha256 = load_strict_json_file(schema_path)
        register, register_raw, register_sha256 = load_strict_json_file(register_path)

        schema_violations = validate_decision_record_schema(schema)
        violations.extend(schema_violations)

        reg_violations, tuple_map, register_summary = validate_open_decisions_register(
            register,
            register_raw,
            require_all_pending=run_check_register or run_selftest,
        )
        violations.extend(reg_violations)

        if run_record and args.record is not None:
            record_obj, _record_raw, _record_sha = load_strict_json_file(args.record.resolve())
            any_pending = register_summary.get("pending_count", 15) > 0
            rec_violations, record_summary = validate_decision_record(
                record_obj,
                schema,
                tuple_map,
                any_register_decision_pending=any_pending,
            )
            violations.extend(rec_violations)

        if run_selftest:
            st_violations, self_test_summary = run_self_test(schema, register, register_raw)
            violations.extend(st_violations)

    except KernelDecisionsGateError as exc:
        violations.append(GateViolation(exc.code, str(exc)))

    passed = len(violations) == 0
    report = GateReport(
        mode=mode_label,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        schema_path=schema_path.as_posix(),
        schema_sha256=schema_sha256,
        register_path=register_path.as_posix(),
        register_sha256=register_sha256,
        violations=tuple(violations),
        register_summary=register_summary,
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
