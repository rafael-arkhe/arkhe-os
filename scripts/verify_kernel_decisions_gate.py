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
   - `alternatives_considered` com >= 2 alternativas técnicas distintas;
   - `residual_risk` não vazio;
   - `evidence_artifacts` selados com `^sha256:[0-9a-f]{64}$` e rejeição de digests
     degenerados (`0*64`, `f*64`) ou duplicados;
   - separação estrita `approver_identity != proposer_identity` (`self_approval_allowed = false`,
     `independent_approval_required = true`);
   - consistência de `decision_status` (`PENDING` vs `APPROVED` com `selected_alternative`,
     `approver_identity`, `approval_signature` e `evidence_artifacts`);
   - rejeição fail-closed de qualquer remoção ou relaxamento de
     `IMPLEMENTATION = NOT_AUTHORIZED`, `PRODUCTION_CONFIG = NOT_GENERATED`,
     `BUILD = NOT_AUTHORIZED`, `TESTS = NOT_RUN`, `HOMOLOGATION = NOT_ESTABLISHED`,
     `HARDWARE/PCR/TRUST_ANCHORS = NOT_SELECTED` ou `FREEZE = NOT_AUTHORIZED`
     enquanto qualquer decisão `D01–D15` permanecer `PENDING`.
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
import math
import re
import unicodedata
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
EXPECTED_KDOC_FOUNDATION_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(1, 9))
EXPECTED_KDOC_TRACK_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(9, 17))
EXPECTED_ALL_KDOC_IDS: tuple[str, ...] = tuple(f"KDOC-{i:02d}" for i in range(1, 17))
EXPECTED_KDOC_FOUNDATION_STATUSES: dict[str, str] = {
    "KDOC-01": "SPECIFIED_DRAFT",
    "KDOC-02": "ARCHITECTURE_PROPOSAL",
    "KDOC-03": "ARCHITECTURE_PROPOSAL",
    "KDOC-04": "THREAT_MODEL_DRAFT_ACCEPTABLE_FOR_REVIEW",
    "KDOC-05": "SECURITY_BASELINE_DRAFT",
    "KDOC-06": "BOOT_INTEGRITY_PROTOCOL_SPECIFIED_DRAFT",
    "KDOC-07": "BOOT_ATTESTATION_EVIDENCE_MODEL_SPECIFIED_DRAFT",
    "KDOC-08": "JSON_SCHEMA_DRAFT_SPECIFIED",
}
ALLOWED_KDOC_TRACK_STATUSES: frozenset[str] = frozenset(
    {
        "PRE_IMPLEMENTATION_PENDING",
        "SPECIFIED_DRAFT",
    }
)
ALLOWED_RESIDUAL_RISKS: frozenset[str] = frozenset(f"RR{i:02d}" for i in range(1, 13))

EVIDENCE_REF_RE = re.compile(r"\A(?:KDOC-(?:0[1-9]|1[0-6])|KSB-EV-(?:0[1-9]|1[0-8]))\Z")
SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
UTC_ISO_RE = re.compile(
    r"\A[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,9})?(?:Z|[+-][0-9]{2}:[0-9]{2})\Z"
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

REQUIRED_REGISTER_LOCKS: dict[str, str] = dict(REQUIRED_RECORD_LOCKS)

REQUIRED_REGISTER_LOCK_TOKENS: tuple[str, ...] = REQUIRED_LOCK_TOKENS

FORBIDDEN_PROMOTED_LOCK_TOKENS: tuple[str, ...] = (
    "IMPLEMENTATION = AUTHORIZED",
    "PRODUCTION_CONFIG = GENERATED",
    "BUILD = AUTHORIZED",
    "TESTS = PASSED",
    "HOMOLOGATION = ESTABLISHED",
    "HARDWARE/PCR/TRUST_ANCHORS = SELECTED",
    "FREEZE = AUTHORIZED",
)

REQUIRED_SCHEMA_FIELDS: tuple[str, ...] = (
    "schema_version",
    "contract_id",
    "record_id",
    "substrate",
    "register_ref",
    "decision_id",
    "adr_id",
    "blocker_id",
    "platform_decision_id",
    "kdoc_refs",
    "planes",
    "decision_status",
    "selected_alternative",
    "alternatives_considered",
    "residual_risk",
    "required_evidence",
    "evidence_artifacts",
    "approver_role",
    "proposer_identity",
    "approver_identity",
    "self_approval_allowed",
    "independent_approval_required",
    "approval_signature",
    "hardware_selection_status",
    "pre_implementation_locks",
    "violation_codes",
    "record_digest",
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


def _contains_control_chars(value: str) -> bool:
    return any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in value)


def _is_valid_sha256_prefixed(value: Any) -> bool:
    return (
        isinstance(value, str)
        and not _contains_control_chars(value)
        and bool(SHA256_PREFIXED_RE.fullmatch(value))
    )


def _build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker Draft 2020-12 com validação estrita RFC 3339 de `date-time`."""
    checker = FormatChecker()

    @checker.checks("date-time", ValueError)
    def _check_date_time(value: object) -> bool:
        if not isinstance(value, str):
            return True
        if _contains_control_chars(value) or not UTC_ISO_RE.fullmatch(value):
            raise ValueError(f"timestamp RFC 3339 inválido: {value!r}")
        normalized = f"{value[:-1]}+00:00" if value.endswith("Z") else value
        datetime.fromisoformat(normalized)
        return True

    return checker


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas literais e colisões Unicode NFC no mesmo objeto JSON."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise KernelDecisionsGateError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise KernelDecisionsGateError(
                "JSON_NFC_KEY_COLLISION",
                f"colisão Unicode NFC entre chaves JSON detectada (fail-closed): "
                f"{seen_nfc[nfc_key]!r} e {key!r}",
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise KernelDecisionsGateError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def _parse_finite_float(token: str) -> float:
    """Converte literal numérico para `float` rejeitando overflow IEEE-754 não finito."""
    value = float(token)
    if not math.isfinite(value):
        raise KernelDecisionsGateError(
            "JSON_NON_FINITE",
            f"overflow IEEE-754 ou número JSON não finito proibido: {token!r}",
        )
    return value


def _reject_utf8_surrogates_iterative(root: Any, source_label: str) -> None:
    """Rejeita surrogates UTF-8 (U+D800..U+DFFF) em toda a árvore JSON em O(N) iterativo."""
    stack: list[Any] = [root]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            try:
                current.encode("utf-8")
            except UnicodeEncodeError as exc:
                raise KernelDecisionsGateError(
                    "JSON_UTF8_SURROGATE",
                    f"surrogate UTF-8 proibido em {source_label}: {exc}",
                ) from exc
        elif isinstance(current, dict):
            stack.extend(current.keys())
            stack.extend(current.values())
        elif isinstance(current, list):
            stack.extend(current)


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito AACA/F0.1 (duplicatas, NFC, finitos e UTF-8)."""
    if not isinstance(raw_text, str):
        raise KernelDecisionsGateError(
            "JSON_INVALID", f"entrada JSON deve ser str em {source_label}"
        )
    if not raw_text.strip():
        raise KernelDecisionsGateError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        raw_text.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise KernelDecisionsGateError(
            "JSON_UTF8_SURROGATE",
            f"surrogate UTF-8 proibido em {source_label}: {exc}",
        ) from exc
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise KernelDecisionsGateError(
            "JSON_INVALID", f"JSON inválido em {source_label}: {exc}"
        ) from exc

    _reject_utf8_surrogates_iterative(parsed, source_label)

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
        if meta.get("substrate") != CANONICAL_SUBSTRATE:
            violations.append(
                GateViolation(
                    "SCHEMA_SUBSTRATE_MISMATCH",
                    f"x-aos-contract.substrate inválido: {meta.get('substrate')!r}",
                )
            )
        if meta.get("hardware_selection_status") != "NOT_SELECTED":
            violations.append(
                GateViolation(
                    "SCHEMA_HARDWARE_LOCK_INVALID",
                    "x-aos-contract.hardware_selection_status deve permanecer 'NOT_SELECTED'",
                )
            )
        if meta.get("self_approval_rule") != "approver_identity != proposer_identity":
            violations.append(
                GateViolation(
                    "SCHEMA_APPROVER_RULE_INVALID",
                    "x-aos-contract.self_approval_rule deve exigir approver_identity != proposer_identity",
                )
            )
        meta_locks = meta.get("locks")
        if meta_locks != REQUIRED_RECORD_LOCKS:
            violations.append(
                GateViolation(
                    "SCHEMA_LOCKS_INVALID",
                    f"x-aos-contract.locks divergente das travas obrigatórias: {meta_locks!r}",
                )
            )
        declared_tokens = meta.get("lock_tokens")
        if not isinstance(declared_tokens, list):
            violations.append(
                GateViolation(
                    "SCHEMA_LOCK_TOKENS_MISSING",
                    "x-aos-contract.lock_tokens ausente",
                )
            )
        else:
            for token in REQUIRED_LOCK_TOKENS:
                if token not in declared_tokens:
                    violations.append(
                        GateViolation(
                            "SCHEMA_LOCK_TOKEN_MISSING",
                            f"trava obrigatória ausente em x-aos-contract.lock_tokens: {token}",
                        )
                    )

    props = schema.get("properties")
    if isinstance(props, dict):
        if props.get("self_approval_allowed", {}).get("const") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_SELF_APPROVAL_RULE_INVALID",
                    "properties.self_approval_allowed deve fixar const=false",
                )
            )
        if props.get("independent_approval_required", {}).get("const") is not True:
            violations.append(
                GateViolation(
                    "SCHEMA_INDEPENDENT_APPROVAL_RULE_INVALID",
                    "properties.independent_approval_required deve fixar const=true",
                )
            )
        if props.get("hardware_selection_status", {}).get("const") != "NOT_SELECTED":
            violations.append(
                GateViolation(
                    "SCHEMA_HARDWARE_LOCK_INVALID",
                    "properties.hardware_selection_status deve fixar const='NOT_SELECTED'",
                )
            )
        locks_schema = props.get("pre_implementation_locks")
        if not isinstance(locks_schema, dict):
            violations.append(
                GateViolation(
                    "SCHEMA_LOCKS_MISSING",
                    "properties.pre_implementation_locks ausente no schema",
                )
            )
        else:
            lock_props = locks_schema.get("properties")
            if not isinstance(lock_props, dict):
                violations.append(
                    GateViolation(
                        "SCHEMA_LOCKS_INVALID",
                        "properties.pre_implementation_locks.properties ausente no schema",
                    )
                )
            else:
                for lock_key, expected_val in REQUIRED_RECORD_LOCKS.items():
                    if lock_props.get(lock_key, {}).get("const") != expected_val:
                        violations.append(
                            GateViolation(
                                "SCHEMA_LOCK_CONST_INVALID",
                                f"pre_implementation_locks.{lock_key} deve fixar const={expected_val!r}",
                            )
                        )

    return violations


def validate_open_decisions_register(
    register: dict[str, Any],
    raw_register_text: str,
    *,
    require_all_pending: bool = True,
    repo_root: Path | None = None,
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

    kdoc_foundation = register.get("kdoc_foundation")
    seen_kdoc_foundation: list[str] = []
    if not isinstance(kdoc_foundation, list) or len(kdoc_foundation) != 8:
        violations.append(
            GateViolation(
                "REGISTER_KDOC_COVERAGE_INVALID",
                "registro deve declarar exatamente 8 entradas em kdoc_foundation (KDOC-01..KDOC-08)",
            )
        )
        kdoc_foundation = []
    else:
        for idx, item in enumerate(kdoc_foundation):
            if not isinstance(item, dict):
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_ENTRY_INVALID",
                        f"entrada kdoc_foundation[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            kdoc_id = item.get("kdoc_id")
            if isinstance(kdoc_id, str):
                seen_kdoc_foundation.append(kdoc_id)
            expected_status = EXPECTED_KDOC_FOUNDATION_STATUSES.get(str(kdoc_id))
            kdoc_status = item.get("status")
            if expected_status is None or kdoc_status != expected_status:
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_STATUS_INVALID",
                        f"{kdoc_id!r} em kdoc_foundation deve manter status {expected_status!r} "
                        f"(obtido {kdoc_status!r})",
                    )
                )
            art_path = item.get("artifact_path")
            if not isinstance(art_path, str) or not art_path.strip():
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_PATH_INVALID",
                        f"{kdoc_id!r} em kdoc_foundation deve declarar artifact_path não vazio",
                    )
                )
            elif repo_root is not None and not (repo_root / art_path).is_file():
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_ARTIFACT_MISSING",
                        f"artefato de {kdoc_id} ausente em disco: {art_path}",
                    )
                )
            companions = item.get("companion_paths", [])
            if not isinstance(companions, list) or not all(
                isinstance(p, str) and p.strip() for p in companions
            ):
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_PATH_INVALID",
                        f"{kdoc_id!r} em kdoc_foundation possui companion_paths inválido",
                    )
                )
            elif repo_root is not None:
                for comp_path in companions:
                    if not (repo_root / comp_path).is_file():
                        violations.append(
                            GateViolation(
                                "REGISTER_KDOC_ARTIFACT_MISSING",
                                f"artefato complementar de {kdoc_id} ausente em disco: {comp_path}",
                            )
                        )

    kdoc_track = register.get("kdoc_track")
    seen_kdoc_track: list[str] = []
    if not isinstance(kdoc_track, list) or len(kdoc_track) != 8:
        violations.append(
            GateViolation(
                "REGISTER_KDOC_COVERAGE_INVALID",
                "registro deve declarar exatamente 8 entradas em kdoc_track (KDOC-09..KDOC-16)",
            )
        )
        kdoc_track = []
    else:
        for idx, item in enumerate(kdoc_track):
            if not isinstance(item, dict):
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_ENTRY_INVALID",
                        f"entrada kdoc_track[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            kdoc_id = item.get("kdoc_id")
            if isinstance(kdoc_id, str):
                seen_kdoc_track.append(kdoc_id)
            kdoc_status = item.get("status")
            if kdoc_status not in ALLOWED_KDOC_TRACK_STATUSES:
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_STATUS_INVALID",
                        f"{kdoc_id!r} em kdoc_track possui status não autorizado: {kdoc_status!r}",
                    )
                )
            art_path = item.get("artifact_path")
            if not isinstance(art_path, str) or not art_path.strip():
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_PATH_INVALID",
                        f"{kdoc_id!r} em kdoc_track deve declarar artifact_path não vazio",
                    )
                )
            elif repo_root is not None and not (repo_root / art_path).is_file():
                violations.append(
                    GateViolation(
                        "REGISTER_KDOC_ARTIFACT_MISSING",
                        f"artefato de {kdoc_id} ausente em disco: {art_path}",
                    )
                )

    if sorted(seen_kdoc_foundation) != list(EXPECTED_KDOC_FOUNDATION_IDS):
        violations.append(
            GateViolation(
                "REGISTER_KDOC_COVERAGE_INVALID",
                f"conjunto KDOC-01..08 incompleto ou duplicado em kdoc_foundation: {seen_kdoc_foundation}",
            )
        )
    if sorted(seen_kdoc_track) != list(EXPECTED_KDOC_TRACK_IDS):
        violations.append(
            GateViolation(
                "REGISTER_KDOC_COVERAGE_INVALID",
                f"conjunto KDOC-09..16 incompleto ou duplicado em kdoc_track: {seen_kdoc_track}",
            )
        )
    if sorted(seen_kdoc_foundation + seen_kdoc_track) != list(EXPECTED_ALL_KDOC_IDS):
        violations.append(
            GateViolation(
                "REGISTER_KDOC_COVERAGE_INVALID",
                "cobertura consolidada KDOC-01..16 incompleta ou duplicada no registro",
            )
        )

    summary: dict[str, Any] = {
        "decision_count": len(decisions),
        "pending_count": len(pending_decisions),
        "pending_decisions": sorted(pending_decisions),
        "kdoc_foundation_count": len(seen_kdoc_foundation),
        "kdoc_track_count": len(seen_kdoc_track),
        "kdoc_total_count": len(seen_kdoc_foundation) + len(seen_kdoc_track),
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

    alternatives = record.get("alternatives_considered")
    valid_alternatives: list[str] = []
    if not isinstance(alternatives, list) or len(alternatives) < 2:
        violations.append(
            GateViolation(
                "INSUFFICIENT_ALTERNATIVES",
                "alternatives_considered deve declarar ao menos 2 alternativas técnicas",
            )
        )
    else:
        seen_alts: set[str] = set()
        for idx, alt in enumerate(alternatives):
            if not isinstance(alt, str) or not alt.strip():
                violations.append(
                    GateViolation(
                        "INVALID_ALTERNATIVE_ENTRY",
                        f"alternatives_considered[{idx}] deve ser string não vazia",
                    )
                )
                continue
            normalized_alt = alt.strip()
            if normalized_alt in seen_alts:
                violations.append(
                    GateViolation(
                        "DUPLICATE_ALTERNATIVE",
                        f"alternativa duplicada em alternatives_considered: {alt!r}",
                    )
                )
            seen_alts.add(normalized_alt)
            valid_alternatives.append(alt)

    status = record.get("decision_status")
    selected_alt = record.get("selected_alternative")
    if status == "APPROVED":
        if not isinstance(selected_alt, str) or selected_alt not in valid_alternatives:
            violations.append(
                GateViolation(
                    "SELECTED_ALTERNATIVE_NOT_EVALUATED",
                    f"selected_alternative {selected_alt!r} não corresponde a nenhuma entrada de alternatives_considered",
                )
            )
    elif status == "PENDING" and selected_alt is not None:
        violations.append(
            GateViolation(
                "PENDING_WITH_SELECTED_ALTERNATIVE",
                f"registro em status PENDING não pode definir selected_alternative: {selected_alt!r}",
            )
        )

    residual_risk = record.get("residual_risk")
    if not isinstance(residual_risk, str) or not residual_risk.strip():
        violations.append(
            GateViolation(
                "MISSING_RESIDUAL_RISK",
                "residual_risk deve ser string não vazia",
            )
        )

    if "record_digest" in record and not _is_valid_sha256_prefixed(record.get("record_digest")):
        violations.append(
            GateViolation(
                "SCHEMA_VALIDATION_FAILED",
                r"record_digest deve casar \Asha256:[0-9a-f]{64}\Z sem caracteres de controle: "
                f"{record.get('record_digest')!r}",
            )
        )

    evidence_artifacts = record.get("evidence_artifacts")
    seen_evidence_keys: set[tuple[str, str]] = set()
    if not isinstance(evidence_artifacts, list):
        violations.append(
            GateViolation(
                "INVALID_EVIDENCE_ARTIFACTS",
                "evidence_artifacts deve ser uma lista JSON",
            )
        )
    else:
        if status == "APPROVED" and len(evidence_artifacts) < 1:
            violations.append(
                GateViolation(
                    "MISSING_EVIDENCE_ARTIFACTS",
                    "decision_status=APPROVED exige ao menos um item em evidence_artifacts",
                )
            )
        for idx, ev in enumerate(evidence_artifacts):
            if not isinstance(ev, dict):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_ENTRY",
                        f"evidence_artifacts[{idx}] deve ser objeto JSON",
                    )
                )
                continue
            ev_id = ev.get("evidence_id")
            art_path = ev.get("artifact_path")
            digest = ev.get("sha256")
            if not isinstance(ev_id, str) or not ev_id.strip() or _contains_control_chars(ev_id):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_REF_ID",
                        f"evidence_artifacts[{idx}].evidence_id deve ser string não vazia sem "
                        f"caracteres de controle: {ev_id!r}",
                    )
                )
            if not _is_valid_sha256_prefixed(digest):
                violations.append(
                    GateViolation(
                        "INVALID_EVIDENCE_DIGEST",
                        f"evidence_artifacts[{idx}].sha256 deve casar "
                        rf"\Asha256:[0-9a-f]{{64}}\Z sem caracteres de controle: {digest!r}",
                    )
                )
            elif digest in DEGENERATE_SHA256_DIGESTS:
                violations.append(
                    GateViolation(
                        "DEGENERATE_EVIDENCE_DIGEST",
                        f"evidence_artifacts[{idx}].sha256 rejeitado por ser digest degenerado: {digest}",
                    )
                )
            if isinstance(ev_id, str) and isinstance(art_path, str):
                ev_key = (ev_id, art_path)
                if ev_key in seen_evidence_keys:
                    violations.append(
                        GateViolation(
                            "DUPLICATE_EVIDENCE_REF",
                            f"evidência duplicada em evidence_artifacts: {ev_key!r}",
                        )
                    )
                seen_evidence_keys.add(ev_key)

    if record.get("self_approval_allowed") is not False:
        violations.append(
            GateViolation(
                "SELF_APPROVAL_DETECTED",
                "self_approval_allowed deve permanecer estritamente false",
            )
        )
    if record.get("independent_approval_required") is not True:
        violations.append(
            GateViolation(
                "SELF_APPROVAL_DETECTED",
                "independent_approval_required deve permanecer estritamente true",
            )
        )

    proposer = record.get("proposer_identity")
    approver = record.get("approver_identity")
    if isinstance(proposer, str) and isinstance(approver, str):
        if proposer.strip() and proposer.strip().casefold() == approver.strip().casefold():
            violations.append(
                GateViolation(
                    "SELF_APPROVAL_DETECTED",
                    f"approver_identity deve diferir de proposer_identity ({proposer.strip()!r})",
                )
            )

    locks_must_hold = any_register_decision_pending or status != "APPROVED"
    if locks_must_hold:
        if record.get("hardware_selection_status") != "NOT_SELECTED":
            violations.append(
                GateViolation(
                    "PREMATURE_LOCK_RELAXATION",
                    "hardware_selection_status deve permanecer 'NOT_SELECTED' enquanto qualquer D01–D15 estiver PENDING",
                )
            )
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

        for field_name, text_val in (
            ("residual_risk", residual_risk),
            ("selected_alternative", selected_alt),
        ):
            if isinstance(text_val, str):
                for bad_token in FORBIDDEN_PROMOTED_LOCK_TOKENS:
                    if bad_token in text_val:
                        violations.append(
                            GateViolation(
                                "PREMATURE_LOCK_RELAXATION",
                                f"alegação de trava promovida proibida em {field_name}: {bad_token}",
                            )
                        )

    summary: dict[str, Any] = {
        "decision_id": dec_id,
        "adr_id": adr_id,
        "blocker_id": blk_id,
        "platform_decision_id": pd_id,
        "decision_status": status,
        "alternatives_count": len(valid_alternatives),
        "evidence_artifacts_count": len(evidence_artifacts)
        if isinstance(evidence_artifacts, list)
        else 0,
        "locks_enforced": locks_must_hold,
    }
    return violations, summary


def build_synthetic_valid_record(*, status: str = "PENDING") -> dict[str, Any]:
    """Constrói um registro sintético em memória compatível com o schema canônico para autoteste."""
    is_approved = status == "APPROVED"
    alt_01 = "Perfil primário x86_64 com Intel VT-d / AMD-Vi e TPM 2.0 discreto (dTPM) sob AOS-HW-REF-001"
    alt_02 = "Perfil dual x86_64 + aarch64 (ARM SMMU + fTPM/dTPM) com requisitos mínimos de SMAP/SMEP/PAN/PAC"
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "record_id": "KDR-D01-0001",
        "substrate": CANONICAL_SUBSTRATE,
        "register_ref": DEFAULT_REGISTER_REL.as_posix(),
        "decision_id": "D01",
        "adr_id": "ADR-KSB-001",
        "blocker_id": "KSB-B01",
        "platform_decision_id": "AK-PD-02",
        "kdoc_refs": ["KDOC-02", "KDOC-04", "KDOC-05", "KDOC-14"],
        "planes": ["P1", "P2"],
        "decision_status": status,
        "selected_alternative": alt_01 if is_approved else None,
        "alternatives_considered": [alt_01, alt_02],
        "residual_risk": (
            "RR02/RR03 — Heterogeneidade de firmware e microarquitetura pode expor canais "
            "laterais ou lacunas de IOMMU fora do perfil homologado."
        ),
        "required_evidence": [
            "KSB-EV-03",
            "BIC-E01",
            "KDOC-14 (Perfil de Hardware de Referência e Plataforma)",
        ],
        "evidence_artifacts": (
            [
                {
                    "evidence_id": "KDOC-14",
                    "artifact_path": "docs/contracts/ARKHE-OS-KERNEL-PLATFORM-REFERENCE-PROFILE-v0.1.md",
                    "sha256": f"sha256:{'a' * 64}",
                },
                {
                    "evidence_id": "KSB-EV-03",
                    "artifact_path": "docs/contracts/kernel-security-baseline-v0.1.json",
                    "sha256": f"sha256:{'b' * 64}",
                },
            ]
            if is_approved
            else []
        ),
        "approver_role": "Comitê de Arquitetura de Hardware e Trust Kernel (Arkhe-OS)",
        "proposer_identity": "proposer.kernel-arch@arkhe.local",
        "approver_identity": "independent.chair@arkhe.local" if is_approved else None,
        "self_approval_allowed": False,
        "independent_approval_required": True,
        "approval_signature": (
            {
                "algorithm": "HYBRID_ED25519_ML_DSA_65",
                "key_id": "arkhe-kdr-approver-key-01",
                "signature_ref": f"sig:sha256:{'c' * 64}",
                "signed_at_utc": "2027-01-01T00:00:00Z",
            }
            if is_approved
            else None
        ),
        "hardware_selection_status": "NOT_SELECTED",
        "pre_implementation_locks": dict(REQUIRED_RECORD_LOCKS),
        "violation_codes": [],
        "record_digest": f"sha256:{'d' * 64}",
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

    # 4. Negativo: auto-aprovação (mesma identidade exata).
    same_principal_rec = copy.deepcopy(approved_record_with_locks)
    same_principal_rec["approver_identity"] = same_principal_rec["proposer_identity"]
    _record_case(
        "negative_self_approval_same_identity",
        expected_pass=False,
        actual_violations=validate_decision_record(
            same_principal_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELF_APPROVAL_DETECTED",
    )

    # 5. Negativo: auto-aprovação (normalização case/whitespace).
    same_casefold_rec = copy.deepcopy(approved_record_with_locks)
    same_casefold_rec["approver_identity"] = f"  {same_casefold_rec['proposer_identity'].upper()}  "
    _record_case(
        "negative_self_approval_casefold",
        expected_pass=False,
        actual_violations=validate_decision_record(
            same_casefold_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELF_APPROVAL_DETECTED",
    )

    # 6. Negativo: self_approval_allowed=True.
    self_flag_rec = copy.deepcopy(approved_record_with_locks)
    self_flag_rec["self_approval_allowed"] = True
    _record_case(
        "negative_self_approval_flag_true",
        expected_pass=False,
        actual_violations=validate_decision_record(
            self_flag_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELF_APPROVAL_DETECTED",
    )

    # 7. Negativo: menos de 2 alternativas avaliadas.
    one_alt_rec = copy.deepcopy(pending_record)
    one_alt_rec["alternatives_considered"] = one_alt_rec["alternatives_considered"][:1]
    _record_case(
        "negative_single_alternative",
        expected_pass=False,
        actual_violations=validate_decision_record(
            one_alt_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INSUFFICIENT_ALTERNATIVES",
    )

    # 8. Negativo: alternativa selecionada fora de alternatives_considered.
    bad_sel_rec = copy.deepcopy(approved_record_with_locks)
    bad_sel_rec["selected_alternative"] = "Alternativa não avaliada"
    _record_case(
        "negative_selected_alternative_not_evaluated",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_sel_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SELECTED_ALTERNATIVE_NOT_EVALUATED",
    )

    # 9. Negativo: sha256 inválido em evidence_artifacts.
    bad_sha_rec = copy.deepcopy(approved_record_with_locks)
    bad_sha_rec["evidence_artifacts"][0]["sha256"] = "sha256:INVALID_HEX"
    _record_case(
        "negative_invalid_evidence_sha256",
        expected_pass=False,
        actual_violations=validate_decision_record(
            bad_sha_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_EVIDENCE_DIGEST",
    )

    # 9b. Negativo: trailing newline em evidence_artifacts[0].sha256.
    trailing_nl_ev_rec = copy.deepcopy(approved_record_with_locks)
    trailing_nl_ev_rec["evidence_artifacts"][0]["sha256"] = (
        f"{trailing_nl_ev_rec['evidence_artifacts'][0]['sha256']}\n"
    )
    _record_case(
        "negative_trailing_newline_evidence_sha256",
        expected_pass=False,
        actual_violations=validate_decision_record(
            trailing_nl_ev_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="INVALID_EVIDENCE_DIGEST",
    )

    # 9c. Negativo: trailing newline em record_digest.
    trailing_nl_rec_digest = copy.deepcopy(approved_record_with_locks)
    if isinstance(trailing_nl_rec_digest.get("record_digest"), str):
        trailing_nl_rec_digest["record_digest"] = f"{trailing_nl_rec_digest['record_digest']}\n"
    else:
        trailing_nl_rec_digest["record_digest"] = f"sha256:{'a' * 64}\n"
    _record_case(
        "negative_trailing_newline_record_digest",
        expected_pass=False,
        actual_violations=validate_decision_record(
            trailing_nl_rec_digest, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="SCHEMA_VALIDATION_FAILED",
    )

    # 10. Negativo: sha256 degenerado (todos zeros) em evidence_artifacts.
    zero_sha_rec = copy.deepcopy(approved_record_with_locks)
    zero_sha_rec["evidence_artifacts"][0]["sha256"] = f"sha256:{'0' * 64}"
    _record_case(
        "negative_degenerate_evidence_sha256",
        expected_pass=False,
        actual_violations=validate_decision_record(
            zero_sha_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="DEGENERATE_EVIDENCE_DIGEST",
    )

    # 11. Negativo: APPROVED sem evidence_artifacts.
    no_ev_rec = copy.deepcopy(approved_record_with_locks)
    no_ev_rec["evidence_artifacts"] = []
    _record_case(
        "negative_approved_without_evidence",
        expected_pass=False,
        actual_violations=validate_decision_record(
            no_ev_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="MISSING_EVIDENCE_ARTIFACTS",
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

    # 13. Negativo: tentativa de promover cada uma das 6 travas enquanto D01–D15 está PENDING.
    lock_mutations: tuple[tuple[str, str], ...] = (
        ("IMPLEMENTATION", "AUTHORIZED"),
        ("PRODUCTION_CONFIG", "GENERATED"),
        ("BUILD", "AUTHORIZED"),
        ("TESTS", "PASSED"),
        ("HOMOLOGATION", "ESTABLISHED"),
        ("FREEZE", "AUTHORIZED"),
    )
    for lock_key, bad_value in lock_mutations:
        mutated_rec = copy.deepcopy(approved_record_with_locks)
        mutated_rec["pre_implementation_locks"][lock_key] = bad_value
        _record_case(
            f"negative_lock_relaxed_{lock_key.lower()}",
            expected_pass=False,
            actual_violations=validate_decision_record(
                mutated_rec, schema, tuple_map, any_register_decision_pending=True
            )[0],
            required_code="PREMATURE_LOCK_RELAXATION",
        )

    # 14. Negativo: hardware_selection_status promovido para SELECTED.
    hw_selected_rec = copy.deepcopy(approved_record_with_locks)
    hw_selected_rec["hardware_selection_status"] = "SELECTED"
    _record_case(
        "negative_hardware_selection_promoted",
        expected_pass=False,
        actual_violations=validate_decision_record(
            hw_selected_rec, schema, tuple_map, any_register_decision_pending=True
        )[0],
        required_code="PREMATURE_LOCK_RELAXATION",
    )

    # 15. Negativo: registro com decisão fora de PENDING.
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

    # 16. Negativo: registro com trava adulterada.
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

    # 17. Negativo: registro com entrada ausente em kdoc_foundation (KDOC-01..08).
    mutated_reg_kdoc_missing = copy.deepcopy(register)
    mutated_reg_kdoc_missing["kdoc_foundation"].pop()
    _record_case(
        "negative_register_kdoc_foundation_missing_entry",
        expected_pass=False,
        actual_violations=validate_open_decisions_register(
            mutated_reg_kdoc_missing,
            json.dumps(mutated_reg_kdoc_missing),
            require_all_pending=True,
        )[0],
        required_code="REGISTER_KDOC_COVERAGE_INVALID",
    )

    # 18. Negativo: registro com promoção não autorizada de status em kdoc_foundation.
    mutated_reg_kdoc_status = copy.deepcopy(register)
    mutated_reg_kdoc_status["kdoc_foundation"][3]["status"] = "APPROVED"
    _record_case(
        "negative_register_kdoc_foundation_status_promoted",
        expected_pass=False,
        actual_violations=validate_open_decisions_register(
            mutated_reg_kdoc_status,
            json.dumps(mutated_reg_kdoc_status),
            require_all_pending=True,
        )[0],
        required_code="REGISTER_KDOC_STATUS_INVALID",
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
            repo_root=repo_root,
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
