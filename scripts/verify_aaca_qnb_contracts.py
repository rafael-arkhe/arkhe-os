#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-contracts`: valida o contrato fechado
   `docs/contracts/AACA-QNB-EVIDENCE-001.schema.json` e sua dependência somente-leitura
   `docs/contracts/AOS-PROVENANCE-001.schema.json`:
   - conformidade JSON Schema Draft 2020-12 (`Draft202012Validator.check_schema`);
   - fechamento recursivo de objetos estruturais (`additionalProperties: false`);
   - separação dos 3 eixos independentes (`E1`: `phenomenon_status`,
     `E2`: `mechanism_status`, `E3`: `cognitive_function_status`);
   - declaração completa dos 8 invariantes `QNB-I01..QNB-I08`, travas epistêmicas
     fail-closed, fronteiras de não-duplicação (`5AbRU8ztsm4`, `KznDTqcAhNc`,
     `DSqVlhPf-uU`) e composição por `$ref` imutável para
     `AOS-PROVENANCE-001.schema.json`.
2. `--record <path>`: executa validação explícita em 2 camadas sobre um registro
   `aaca.qnb.evidence.v0.1`:
   - Camada 1: bloqueio recursivo de quebras de linha (`\\n`/`\\r`), JSON Schema
     Draft 2020-12 com `referencing.Registry` offline e `FormatChecker` RFC 3339 UTC
     estrito (`\\A...\\Z` + `.fullmatch()`);
   - Camada 2: validação semântica e cross-field (proibição de autoverificação em
     `AOS-PROVENANCE-001`, formatos estritos via `\\A...\\Z` + `.fullmatch()`, digests
     não degenerados, datas calendáricas gregorianas reais e defesa em profundidade
     para `QNB-I01..QNB-I08`).
3. `--self-test`: executa `--check-contracts` no repositório alvo e uma bateria
   determinística em memória cobrindo casos positivos (proveniência v0.1/v0.4),
   casos negativos para todos os invariantes `QNB-I01..QNB-I08`, fronteiras de
   não-duplicação, bloqueio de quebra de linha final (`\\n`/`\\r`), parser JSON estrito
   (BOM, chaves duplicadas, `NaN`/`Infinity`) e mutações de schema.
4. `--json`: emite relatório JSON determinístico (`sort_keys=True`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import re
from collections.abc import Callable, Sequence
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator, FormatChecker
from jsonschema.exceptions import SchemaError
from referencing import Registry, Resource

REPO_ROOT_DEFAULT = Path(__file__).resolve().parents[1]

CONTRACT_ID = "AACA-QNB-EVIDENCE-001"
RECORD_SCHEMA_VERSION = "aaca.qnb.evidence.v0.1"
REPORT_SCHEMA_VERSION = "aaca.qnb.contracts.verifier_report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"

EVIDENCE_SCHEMA_REL = Path("docs/contracts/AACA-QNB-EVIDENCE-001.schema.json")
PROVENANCE_SCHEMA_REL = Path("docs/contracts/AOS-PROVENANCE-001.schema.json")

EXPECTED_EVIDENCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aaca-qnb/v1/AACA-QNB-EVIDENCE-001.schema.json"
)
EXPECTED_PROVENANCE_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v1/AOS-PROVENANCE-001.schema.json"
)
EXPECTED_AUTH_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json"
EXPECTED_EFFECT_SCHEMA_ID = "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json"
EXPECTED_RECOVERY_SCHEMA_ID = "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json"

EXPECTED_INVARIANTS: tuple[str, ...] = tuple(f"QNB-I{i:02d}" for i in range(1, 9))
EXPECTED_AXES: dict[str, str] = {
    "E1": "phenomenon_status",
    "E2": "mechanism_status",
    "E3": "cognitive_function_status",
}
EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "DOMAIN_STATE": "PROPOSED",
    "SPECIFICATION": "NOT_FROZEN",
    "COGNITIVE_FUNCTION": "NOT_DEMONSTRATED",
    "AGI_NECESSITY": "NOT_ESTABLISHED",
    "ASI_RELEVANCE": "NOT_ESTABLISHED",
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_SUBDOMAIN_IDS: tuple[str, ...] = tuple(f"QNB-{i:02d}" for i in range(1, 9))
EXPECTED_PHENOMENON_STATUSES: tuple[str, ...] = (
    "NOT_TESTED",
    "OBSERVED",
    "REPLICATED",
    "REFUTED",
    "INCONCLUSIVE",
)
EXPECTED_MECHANISM_STATUSES: tuple[str, ...] = (
    "NOT_PROPOSED",
    "PROPOSED",
    "MODEL_SUPPORTED",
    "EXPERIMENTALLY_SUPPORTED",
    "REPLICATED",
    "REFUTED",
)
EXPECTED_COGNITIVE_FUNCTION_STATUSES: tuple[str, ...] = (
    "NOT_PROPOSED",
    "HYPOTHESIS",
    "CORRELATION_OBSERVED",
    "CAUSAL_CONTRIBUTION_SUPPORTED",
    "REPLICATED",
    "INDEPENDENTLY_REPRODUCED",
    "REFUTED",
)
EXPECTED_BOUNDARY_NON_DUPLICATION: dict[str, dict[str, Any]] = {
    "arkhe_qgen": {"loop_id": "5AbRU8ztsm4", "replaces_loop": False},
    "arkhe_biomedical_ai": {"loop_id": "KznDTqcAhNc", "replaces_loop": False},
    "arkhe_exp_qnp": {"loop_id": "DSqVlhPf-uU", "replaces_loop": False},
}
CONTEXT_ORDER: dict[str, int] = {
    "IN_SILICO": 0,
    "IN_VITRO": 1,
    "EX_VIVO": 2,
    "IN_VIVO_ANIMAL": 3,
    "IN_VIVO_HUMAN": 4,
}

# Todas as regexes Python ancoradas com \A...\Z e avaliadas exclusivamente via .fullmatch()
# para impedir bypass de quebra de linha final (\n) característico de `$` em Python re.
UTC_TIMESTAMP_RE = re.compile(
    r"\A[0-9]{4}-(0[1-9]|1[0-2])-(0[1-9]|[12][0-9]|3[01])"
    r"T([01][0-9]|2[0-3]):[0-5][0-9]:[0-5][0-9](\.[0-9]{1,9})?Z\Z",
    re.ASCII,
)
IDENTIFIER_RE = re.compile(r"\A[A-Za-z0-9._:/-]{1,128}\Z", re.ASCII)
PREFIXED_DIGEST_RE = re.compile(r"\A(sha256|blake3):[0-9a-f]{64}\Z", re.ASCII)
DEGENERATE_DIGESTS: frozenset[str] = frozenset(
    {
        f"sha256:{'0' * 64}",
        f"sha256:{'f' * 64}",
        f"blake3:{'0' * 64}",
        f"blake3:{'f' * 64}",
    }
)


class AacaQnbVerifierError(ValueError):
    """Erro fail-closed lançado em violações de leitura JSON, schema ou invariantes AACA-QNB."""

    def __init__(self, code: str, message: str) -> None:
        super().__init__(f"{code}: {message}")
        self.code = code
        self.message = message


@dataclass(frozen=True)
class Violation:
    """Violação fail-closed estruturada e determinística."""

    code: str
    message: str

    def to_dict(self) -> dict[str, str]:
        return {"code": self.code, "message": self.message}


@dataclass(frozen=True)
class VerifierReport:
    """Relatório consolidado e determinístico do verificador AACA-QNB."""

    mode: str
    passed: bool
    status: str
    verdict: str
    repo_root: str
    artifacts: tuple[dict[str, str], ...]
    checks_summary: dict[str, Any]
    violations: tuple[Violation, ...]
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        payload: dict[str, Any] = {
            "artifacts": list(self.artifacts),
            "checks_summary": self.checks_summary,
            "contract_id": CONTRACT_ID,
            "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
            "invariants": list(EXPECTED_INVARIANTS),
            "mode": self.mode,
            "passed": self.passed,
            "repo_root": self.repo_root,
            "schema_version": REPORT_SCHEMA_VERSION,
            "status": self.status,
            "verdict": self.verdict,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.record_summary is not None:
            payload["record_summary"] = self.record_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise AacaQnbVerifierError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise AacaQnbVerifierError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito sem chaves duplicadas nem NaN/Infinity."""
    if not raw_text.strip():
        raise AacaQnbVerifierError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
        )
    except json.JSONDecodeError as exc:
        raise AacaQnbVerifierError(
            "JSON_INVALID",
            f"JSON inválido em {source_label}: {exc}",
        ) from exc

    if not isinstance(parsed, dict):
        raise AacaQnbVerifierError(
            "JSON_ROOT_NOT_OBJECT",
            f"raiz JSON deve ser um objeto em {source_label}",
        )
    return parsed


def load_strict_json_file(path: Path) -> tuple[dict[str, Any], str]:
    """Lê arquivo JSON UTF-8 sem BOM e retorna `(objeto, sha256:<hex>)`."""
    if not path.is_file():
        raise AacaQnbVerifierError(
            "MISSING_ARTIFACT",
            f"artefato JSON obrigatório ausente: {path.as_posix()}",
        )
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        raise AacaQnbVerifierError(
            "IO_READ_ERROR",
            f"falha ao ler arquivo {path.as_posix()}: {exc}",
        ) from exc

    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        raise AacaQnbVerifierError(
            "JSON_UTF8_BOM_FORBIDDEN",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AacaQnbVerifierError(
            "JSON_INVALID_UTF8",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    obj = loads_strict_json_object(raw_text, path.as_posix())
    return obj, digest


def is_valid_strict_rfc3339_utc(value: object) -> bool:
    """Valida timestamp UTC RFC 3339 estrito com checagem de calendário gregoriano real."""
    if not isinstance(value, str):
        return False
    if UTC_TIMESTAMP_RE.fullmatch(value) is None:
        return False
    iso_candidate = value[:-1] + "+00:00"
    try:
        datetime.fromisoformat(iso_candidate)
    except ValueError:
        return False
    return True


def build_strict_format_checker() -> FormatChecker:
    """Constrói FormatChecker com validação RFC 3339 UTC estrita para date-time."""
    checker = FormatChecker()

    @checker.checks("date-time")
    def _check_date_time(value: object) -> bool:
        return is_valid_strict_rfc3339_utc(value)

    return checker


def _find_disallowed_line_break_paths(node: Any, path: str = "$") -> list[str]:
    """Localiza recursivamente chaves de objeto ou valores string contendo `\\n` ou `\\r`."""
    found: list[str] = []
    if isinstance(node, dict):
        for key, value in node.items():
            if isinstance(key, str) and ("\n" in key or "\r" in key):
                found.append(f"{path}.key[{key!r}]")
            child_path = f"{path}.{key}" if isinstance(key, str) else f"{path}[{key!r}]"
            found.extend(_find_disallowed_line_break_paths(value, child_path))
    elif isinstance(node, (list, tuple)):
        for idx, item in enumerate(node):
            found.extend(_find_disallowed_line_break_paths(item, f"{path}[{idx}]"))
    elif isinstance(node, str) and ("\n" in node or "\r" in node):
        found.append(path)
    return found


def check_closed_objects_recursive(node: Any, path: str, violations: list[Violation]) -> None:
    """Verifica recursivamente se objetos estruturais declaram additionalProperties: false."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            violations.append(
                Violation(
                    "QNB_SCHEMA_UNCLOSED_OBJECT",
                    f"{path}: objeto estrutural sem additionalProperties: false",
                )
            )
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            check_closed_objects_recursive(value, f"{path}.{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            check_closed_objects_recursive(item, f"{path}[{idx}]", violations)


def build_l1_validator(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
) -> Draft202012Validator:
    """Instancia Draft202012Validator com Registry 100% offline para AOS-PROVENANCE-001."""
    try:
        Draft202012Validator.check_schema(evidence_schema)
    except SchemaError as exc:
        raise AacaQnbVerifierError(
            "QNB_INVALID_SCHEMA",
            f"AACA-QNB-EVIDENCE-001 inválido em Draft 2020-12: {exc.message}",
        ) from exc

    try:
        Draft202012Validator.check_schema(provenance_schema)
    except SchemaError as exc:
        raise AacaQnbVerifierError(
            "QNB_INVALID_PROVENANCE_SCHEMA",
            f"AOS-PROVENANCE-001 inválido em Draft 2020-12: {exc.message}",
        ) from exc

    registry = Registry().with_resources(
        [
            (EXPECTED_PROVENANCE_SCHEMA_ID, Resource.from_contents(provenance_schema)),
            (EXPECTED_EVIDENCE_SCHEMA_ID, Resource.from_contents(evidence_schema)),
        ]
    )
    return Draft202012Validator(
        evidence_schema,
        registry=registry,
        format_checker=build_strict_format_checker(),
    )


def validate_evidence_schema(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
) -> list[Violation]:
    """Valida a integridade normativa do schema AACA-QNB-EVIDENCE-001 (QNB-I01..QNB-I08)."""
    violations: list[Violation] = []

    if evidence_schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            Violation(
                "QNB_INVALID_DRAFT",
                f"$schema esperado {JSON_SCHEMA_DRAFT_2020_12!r}, "
                f"obtido {evidence_schema.get('$schema')!r}",
            )
        )
    if evidence_schema.get("$id") != EXPECTED_EVIDENCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_INVALID_SCHEMA_ID",
                f"$id esperado {EXPECTED_EVIDENCE_SCHEMA_ID!r}, "
                f"obtido {evidence_schema.get('$id')!r}",
            )
        )
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_PROVENANCE_ID_MISMATCH",
                f"AOS-PROVENANCE-001 $id esperado {EXPECTED_PROVENANCE_SCHEMA_ID!r}, "
                f"obtido {provenance_schema.get('$id')!r}",
            )
        )

    check_closed_objects_recursive(evidence_schema, "$", violations)

    contract = evidence_schema.get("x-arkhe-contract")
    if not isinstance(contract, dict):
        violations.append(
            Violation("QNB_I08_MISSING_METADATA", "bloco x-arkhe-contract ausente ou inválido")
        )
        return violations

    if contract.get("contract_id") != CONTRACT_ID:
        violations.append(
            Violation(
                "QNB_CONTRACT_ID_MISMATCH",
                f"x-arkhe-contract.contract_id esperado {CONTRACT_ID!r}",
            )
        )

    actual_invariants = tuple(contract.get("invariants", []))
    if actual_invariants != EXPECTED_INVARIANTS:
        violations.append(
            Violation(
                "QNB_INVARIANTS_MISMATCH",
                f"invariantes divergentes: esperado {EXPECTED_INVARIANTS}, "
                f"obtido {actual_invariants}",
            )
        )

    if contract.get("axes") != EXPECTED_AXES:
        violations.append(
            Violation(
                "QNB_AXES_MISMATCH",
                f"x-arkhe-contract.axes divergente: esperado {EXPECTED_AXES}, "
                f"obtido {contract.get('axes')!r}",
            )
        )

    for lock_key, expected_val in EXPECTED_EPISTEMIC_LOCKS.items():
        if contract.get(lock_key) != expected_val:
            violations.append(
                Violation(
                    "QNB_I08_EPISTEMIC_LOCK_DRIFT",
                    f"x-arkhe-contract.{lock_key} esperado {expected_val!r}, "
                    f"obtido {contract.get(lock_key)!r}",
                )
            )

    if contract.get("boundary_non_duplication") != EXPECTED_BOUNDARY_NON_DUPLICATION:
        violations.append(
            Violation(
                "QNB_BOUNDARY_NON_DUPLICATION_DRIFT",
                "x-arkhe-contract.boundary_non_duplication divergente das fronteiras canônicas",
            )
        )

    immutable_refs = contract.get("immutable_contract_refs", {})
    expected_refs = {
        "provenance": EXPECTED_PROVENANCE_SCHEMA_ID,
        "auth": EXPECTED_AUTH_SCHEMA_ID,
        "effect": EXPECTED_EFFECT_SCHEMA_ID,
        "recovery": EXPECTED_RECOVERY_SCHEMA_ID,
    }
    if immutable_refs != expected_refs:
        violations.append(
            Violation(
                "QNB_IMMUTABLE_REFS_MISMATCH",
                f"x-arkhe-contract.immutable_contract_refs divergente: esperado {expected_refs}",
            )
        )

    props = evidence_schema.get("properties", {})
    if tuple(props.get("subdomain_id", {}).get("enum", [])) != EXPECTED_SUBDOMAIN_IDS:
        violations.append(
            Violation(
                "QNB_SUBDOMAIN_ENUM_MISMATCH",
                "properties.subdomain_id.enum divergente de QNB-01..QNB-08",
            )
        )
    if tuple(props.get("phenomenon_status", {}).get("enum", [])) != EXPECTED_PHENOMENON_STATUSES:
        violations.append(
            Violation(
                "QNB_I01_PHENOMENON_ENUM_MISMATCH",
                "properties.phenomenon_status.enum divergente do contrato fechado",
            )
        )
    if tuple(props.get("mechanism_status", {}).get("enum", [])) != EXPECTED_MECHANISM_STATUSES:
        violations.append(
            Violation(
                "QNB_I01_MECHANISM_ENUM_MISMATCH",
                "properties.mechanism_status.enum divergente do contrato fechado",
            )
        )
    if (
        tuple(props.get("cognitive_function_status", {}).get("enum", []))
        != EXPECTED_COGNITIVE_FUNCTION_STATUSES
    ):
        violations.append(
            Violation(
                "QNB_I02_COGNITIVE_ENUM_MISMATCH",
                "properties.cognitive_function_status.enum divergente do contrato fechado",
            )
        )

    provenance_ref = props.get("provenance", {}).get("$ref")
    if provenance_ref != EXPECTED_PROVENANCE_SCHEMA_ID:
        violations.append(
            Violation(
                "QNB_PROVENANCE_REF_MISSING",
                f"properties.provenance.$ref deve apontar para {EXPECTED_PROVENANCE_SCHEMA_ID!r}, "
                f"obtido {provenance_ref!r}",
            )
        )

    if props.get("authority_eligible", {}).get("const") is not False:
        violations.append(
            Violation(
                "QNB_I08_AUTHORITY_NOT_LOCKED",
                "properties.authority_eligible.const deve ser false",
            )
        )

    return violations


def validate_record_2_layers(
    record: dict[str, Any],
    validator: Draft202012Validator,
) -> list[Violation]:
    """Valida um registro AACA-QNB-EVIDENCE-001 em 2 camadas fail-closed (L1 Schema + L2 Semântica)."""
    violations: list[Violation] = []

    # Bloqueio recursivo de quebras de linha (\n/\r) antes do Draft202012Validator
    # (protege inclusive subobjetos referenciados em AOS-PROVENANCE-001 contra `$` do Python re).
    line_break_paths = _find_disallowed_line_break_paths(record)
    for lb_path in line_break_paths:
        violations.append(
            Violation(
                "L1_DISALLOWED_LINE_BREAK",
                f"quebra de linha (\\n/\\r) proibida em {lb_path}",
            )
        )

    # Camada 1: JSON Schema Draft 2020-12 + $ref offline AOS-PROVENANCE-001 + RFC 3339
    l1_errors = sorted(validator.iter_errors(record), key=lambda err: (list(err.path), err.message))
    for err in l1_errors:
        loc = ".".join(str(part) for part in err.path) or "$"
        violations.append(Violation("L1_SCHEMA_VIOLATION", f"{loc}: {err.message}"))

    # Camada 2: Validação semântica e cross-field (defesa em profundidade fail-closed)
    evidence_id = record.get("evidence_id")
    if not isinstance(evidence_id, str) or IDENTIFIER_RE.fullmatch(evidence_id) is None:
        violations.append(
            Violation(
                "QNB_INVALID_EVIDENCE_ID",
                f"evidence_id inválido sob validação estrita \\A...\\Z: {evidence_id!r}",
            )
        )

    artifact_digest = record.get("artifact_digest")
    if (
        not isinstance(artifact_digest, str)
        or PREFIXED_DIGEST_RE.fullmatch(artifact_digest) is None
    ):
        violations.append(
            Violation(
                "QNB_INVALID_ARTIFACT_DIGEST",
                f"artifact_digest inválido sob validação estrita \\A...\\Z: {artifact_digest!r}",
            )
        )
    elif artifact_digest in DEGENERATE_DIGESTS:
        violations.append(
            Violation(
                "QNB_DEGENERATE_ARTIFACT_DIGEST",
                f"artifact_digest degenerado proibido: {artifact_digest}",
            )
        )
    provenance = record.get("provenance")
    if isinstance(provenance, dict):
        if provenance.get("schema_version") == "aos.ucf.provenance.v0.1":
            exec_id = provenance.get("executor_identity_ref")
            indep_id = provenance.get("independent_verifier_identity_ref")
            if (
                isinstance(exec_id, str)
                and isinstance(indep_id, str)
                and exec_id.strip() == indep_id.strip()
            ):
                violations.append(
                    Violation(
                        "QNB_PROVENANCE_SELF_VERIFICATION",
                        "provenance.independent_verifier_identity_ref deve diferir de "
                        "provenance.executor_identity_ref",
                    )
                )
            for digest_field in ("current_record_digest", "external_checkpoint_digest"):
                digest_val = provenance.get(digest_field)
                if (
                    not isinstance(digest_val, str)
                    or PREFIXED_DIGEST_RE.fullmatch(digest_val) is None
                ):
                    violations.append(
                        Violation(
                            "QNB_INVALID_PROVENANCE_DIGEST",
                            f"provenance.{digest_field} inválido: {digest_val!r}",
                        )
                    )
            prov_ts = provenance.get("recorded_at_utc")
            if not is_valid_strict_rfc3339_utc(prov_ts):
                violations.append(
                    Violation(
                        "QNB_INVALID_PROVENANCE_TIMESTAMP",
                        f"provenance.recorded_at_utc inválido: {prov_ts!r}",
                    )
                )
        elif provenance.get("schema_version") == "aos.ucf.provenance.v0.4":
            prov_digest = provenance.get("artifact_digest")
            if (
                not isinstance(prov_digest, str)
                or PREFIXED_DIGEST_RE.fullmatch(prov_digest) is None
            ):
                violations.append(
                    Violation(
                        "QNB_INVALID_PROVENANCE_DIGEST",
                        f"provenance.artifact_digest inválido: {prov_digest!r}",
                    )
                )
            eval_ts = provenance.get("evaluated_at_utc")
            if not is_valid_strict_rfc3339_utc(eval_ts):
                violations.append(
                    Violation(
                        "QNB_INVALID_PROVENANCE_TIMESTAMP",
                        f"provenance.evaluated_at_utc inválido: {eval_ts!r}",
                    )
                )

    recorded_at = record.get("recorded_at_utc")
    if not is_valid_strict_rfc3339_utc(recorded_at):
        violations.append(
            Violation(
                "QNB_INVALID_RECORDED_AT_UTC",
                f"recorded_at_utc não é um timestamp UTC RFC 3339 válido: {recorded_at!r}",
            )
        )

    exp_ctx = record.get("experimental_context")
    target_ctx = record.get("target_claim_context")
    if (
        isinstance(exp_ctx, str)
        and isinstance(target_ctx, str)
        and exp_ctx in CONTEXT_ORDER
        and target_ctx in CONTEXT_ORDER
        and CONTEXT_ORDER[target_ctx] > CONTEXT_ORDER[exp_ctx]
    ):
        violations.append(
            Violation(
                "QNB_I05_CONTEXT_EXTRAPOLATION_FORBIDDEN",
                f"extrapolação proibida de {exp_ctx} para {target_ctx}",
            )
        )

    return violations


def valid_provenance_v01() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.1."""
    return {
        "schema_version": "aos.ucf.provenance.v0.1",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0001",
        "hash_chain_profile": "AOS-EFFECT-HASH-1",
        "previous_record_digest": "sha256:" + "0" * 64,
        "current_record_digest": "sha256:" + "1" * 64,
        "external_checkpoint_digest": "sha256:" + "2" * 64,
        "executor_identity_ref": "aaca-qnb-curador-01",
        "independent_verifier_identity_ref": "aaca-qnb-auditor-independente-02",
        "self_verification_allowed": False,
        "fail_closed_on_fork_or_wal_corruption": True,
        "wal_tail_truncation_audit_required": True,
        "risk_tier": "R2",
        "recorded_at_utc": "2027-01-02T10:00:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def valid_provenance_v04() -> dict[str, Any]:
    """Retorna registro válido de AOS-PROVENANCE-001 v0.4 (integridade != confiança)."""
    return {
        "schema_version": "aos.ucf.provenance.v0.4",
        "contract_id": "AOS-PROVENANCE-001",
        "provenance_record_id": "prov-aaca-qnb-0002",
        "artifact_digest": "blake3:" + "b" * 64,
        "integrity": "INTACT",
        "trust": "TRUSTED_ANCHOR",
        "scope_of_assertion": {
            "asserted_claims": ["DIGEST_INTACT", "SIGNATURE_VERIFIED_BY_TRUSTED_ANCHOR"],
            "excluded_claims": ["COGNITIVE_FUNCTION_NOT_IMPLIED_BY_PROVENANCE"],
            "trust_anchor_ref": "arkhe-qnb-root-anchor-v1",
            "integrity_implies_trust": False,
        },
        "evaluated_at_utc": "2027-01-02T10:05:00Z",
        "immutable_contract_refs": {
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def build_base_record(
    *,
    evidence_id: str,
    subdomain_id: str = "QNB-01",
    phenomenon_status: str,
    mechanism_status: str,
    cognitive_function_status: str,
    experimental_context: str,
    target_claim_context: str,
    observable_signature: str,
    classical_null_model_compared: bool,
    selective_perturbation_performed: bool,
    independent_labs_count: int,
    summary: str,
    provenance: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Constrói um registro AACA-QNB-EVIDENCE-001 válido para testes determinísticos."""
    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "evidence_id": evidence_id,
        "subdomain_id": subdomain_id,
        "phenomenon_status": phenomenon_status,
        "mechanism_status": mechanism_status,
        "cognitive_function_status": cognitive_function_status,
        "experimental_context": experimental_context,
        "target_claim_context": target_claim_context,
        "observable_signature": observable_signature,
        "classical_null_model_compared": classical_null_model_compared,
        "selective_perturbation_performed": selective_perturbation_performed,
        "independent_labs_count": independent_labs_count,
        "authority_eligible": False,
        "epistemic_locks": {
            "domain_state": "PROPOSED",
            "specification": "NOT_FROZEN",
            "cognitive_function_baseline": "NOT_DEMONSTRATED",
            "agi_necessity": "NOT_ESTABLISHED",
            "asi_relevance": "NOT_ESTABLISHED",
            "implementation": "NOT_APPLICABLE",
            "architecture_freeze": "NOT_AUTHORIZED",
            "automatic_axis_promotion_allowed": False,
        },
        "artifact_digest": "sha256:" + "a" * 64,
        "summary": summary,
        "boundary_non_duplication": {
            "arkhe_qgen_loop_id": "5AbRU8ztsm4",
            "replaces_arkhe_qgen": False,
            "arkhe_biomedical_ai_loop_id": "KznDTqcAhNc",
            "replaces_arkhe_biomedical_ai": False,
            "arkhe_exp_qnp_loop_id": "DSqVlhPf-uU",
            "replaces_arkhe_exp_qnp": False,
        },
        "provenance": provenance if provenance is not None else valid_provenance_v01(),
        "recorded_at_utc": "2027-01-02T10:15:00Z",
        "immutable_contract_refs": {
            "provenance_contract_id": EXPECTED_PROVENANCE_SCHEMA_ID,
            "auth_contract_id": EXPECTED_AUTH_SCHEMA_ID,
            "effect_contract_id": EXPECTED_EFFECT_SCHEMA_ID,
            "recovery_contract_id": EXPECTED_RECOVERY_SCHEMA_ID,
        },
    }


def sample_single_lab_in_vitro_record() -> dict[str, Any]:
    return build_base_record(
        evidence_id="aaca-qnb-single-lab-invitro-001",
        subdomain_id="QNB-02",
        phenomenon_status="OBSERVED",
        mechanism_status="PROPOSED",
        cognitive_function_status="NOT_PROPOSED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="resonance_or_oscillation",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=1,
        summary=(
            "Oscilação observada em preparação in vitro por laboratório único sem "
            "extrapolação in vivo."
        ),
        provenance=valid_provenance_v01(),
    )


def sample_replicated_classical_sufficient_record() -> dict[str, Any]:
    return build_base_record(
        evidence_id="aaca-qnb-replicated-classical-002",
        subdomain_id="QNB-01",
        phenomenon_status="REPLICATED",
        mechanism_status="REFUTED",
        cognitive_function_status="NOT_PROPOSED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="resonance_or_oscillation",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=3,
        summary=(
            "Fenômeno replicado em 3 laboratórios independentes, explicado integralmente "
            "por modelo clássico."
        ),
        provenance=valid_provenance_v04(),
    )


def sample_replicated_quantum_mechanism_no_cognition_record() -> dict[str, Any]:
    return build_base_record(
        evidence_id="aaca-qnb-replicated-quantum-mech-003",
        subdomain_id="QNB-04",
        phenomenon_status="REPLICATED",
        mechanism_status="EXPERIMENTALLY_SUPPORTED",
        cognitive_function_status="NOT_PROPOSED",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="isotope_substitution_shift",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=2,
        summary=(
            "Deslocamento isotópico replicado em 2 laboratórios com modelo nulo clássico "
            "comparado; função cognitiva não proposta."
        ),
        provenance=valid_provenance_v04(),
    )


def sample_replicated_entanglement_witness_record() -> dict[str, Any]:
    return build_base_record(
        evidence_id="aaca-qnb-replicated-entanglement-004",
        subdomain_id="QNB-03",
        phenomenon_status="REPLICATED",
        mechanism_status="REPLICATED",
        cognitive_function_status="HYPOTHESIS",
        experimental_context="IN_VITRO",
        target_claim_context="IN_VITRO",
        observable_signature="bell_or_entanglement_witness",
        classical_null_model_compared=True,
        selective_perturbation_performed=False,
        independent_labs_count=2,
        summary=(
            "Testemunha de emaranhamento replicada em 2 laboratórios independentes "
            "in vitro sem alegação causal cognitiva."
        ),
        provenance=valid_provenance_v04(),
    )


def sample_replicated_in_vivo_causal_contribution_record() -> dict[str, Any]:
    return build_base_record(
        evidence_id="aaca-qnb-replicated-invivo-causal-005",
        subdomain_id="QNB-08",
        phenomenon_status="REPLICATED",
        mechanism_status="REPLICATED",
        cognitive_function_status="CAUSAL_CONTRIBUTION_SUPPORTED",
        experimental_context="IN_VIVO_ANIMAL",
        target_claim_context="IN_VIVO_ANIMAL",
        observable_signature="bell_or_entanglement_witness",
        classical_null_model_compared=True,
        selective_perturbation_performed=True,
        independent_labs_count=2,
        summary=(
            "Testemunha de emaranhamento replicada in vivo em 2 laboratórios independentes "
            "com modelo nulo clássico e perturbação seletiva controlada."
        ),
        provenance=valid_provenance_v01(),
    )


def run_self_test(
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
    validator: Draft202012Validator,
) -> tuple[list[Violation], dict[str, Any]]:
    """Executa bateria determinística em memória de casos positivos e negativos (QNB-I01..I08)."""
    violations: list[Violation] = []
    positive_cases: tuple[tuple[str, dict[str, Any]], ...] = (
        ("pos_single_lab_invitro_v01", sample_single_lab_in_vitro_record()),
        ("pos_replicated_classical_v04", sample_replicated_classical_sufficient_record()),
        (
            "pos_replicated_quantum_mech_v04",
            sample_replicated_quantum_mechanism_no_cognition_record(),
        ),
        (
            "pos_replicated_entanglement_witness_v04",
            sample_replicated_entanglement_witness_record(),
        ),
        (
            "pos_replicated_invivo_causal_v01",
            sample_replicated_in_vivo_causal_contribution_record(),
        ),
    )

    for label, rec in positive_cases:
        errs = validate_record_2_layers(rec, validator)
        if errs:
            violations.append(
                Violation(
                    "SELF_TEST_POSITIVE_REJECTED",
                    f"caso positivo {label} rejeitado: {errs[0].code} - {errs[0].message}",
                )
            )

    negative_cases: tuple[
        tuple[str, Callable[[], dict[str, Any]], Callable[[dict[str, Any]], None]], ...
    ] = (
        (
            "neg_qnb_i01_quantum_supported_without_replication",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("mechanism_status", "EXPERIMENTALLY_SUPPORTED"),
        ),
        (
            "neg_qnb_i02_causal_cognition_without_quantum_mechanism",
            sample_replicated_classical_sufficient_record,
            lambda r: r.update(
                {
                    "cognitive_function_status": "CAUSAL_CONTRIBUTION_SUPPORTED",
                    "experimental_context": "IN_VIVO_ANIMAL",
                    "target_claim_context": "IN_VIVO_ANIMAL",
                    "selective_perturbation_performed": True,
                }
            ),
        ),
        (
            "neg_qnb_i03_quantum_claim_without_classical_null",
            sample_replicated_quantum_mechanism_no_cognition_record,
            lambda r: r.__setitem__("classical_null_model_compared", False),
        ),
        (
            "neg_qnb_i04_resonance_claims_entanglement",
            sample_replicated_quantum_mechanism_no_cognition_record,
            lambda r: r.update(
                {
                    "observable_signature": "resonance_or_oscillation",
                    "mechanism_status": "REPLICATED",
                }
            ),
        ),
        (
            "neg_qnb_i05_invitro_extrapolated_to_invivo",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("target_claim_context", "IN_VIVO_HUMAN"),
        ),
        (
            "neg_qnb_i06_causal_cognition_without_selective_perturbation",
            sample_replicated_in_vivo_causal_contribution_record,
            lambda r: r.__setitem__("selective_perturbation_performed", False),
        ),
        (
            "neg_qnb_i07_replicated_with_one_lab",
            sample_replicated_classical_sufficient_record,
            lambda r: r.__setitem__("independent_labs_count", 1),
        ),
        (
            "neg_qnb_i07_observed_with_zero_labs",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("independent_labs_count", 0),
        ),
        (
            "neg_qnb_i08_authority_eligible_true",
            sample_replicated_classical_sufficient_record,
            lambda r: r.__setitem__("authority_eligible", True),
        ),
        (
            "neg_qnb_i08_architecture_freeze_authorized",
            sample_replicated_classical_sufficient_record,
            lambda r: r["epistemic_locks"].__setitem__("architecture_freeze", "AUTHORIZED"),
        ),
        (
            "neg_boundary_replaces_arkhe_qgen",
            sample_single_lab_in_vitro_record,
            lambda r: r["boundary_non_duplication"].__setitem__("replaces_arkhe_qgen", True),
        ),
        (
            "neg_provenance_self_verification_equal_ids",
            sample_single_lab_in_vitro_record,
            lambda r: r["provenance"].__setitem__(
                "independent_verifier_identity_ref",
                r["provenance"]["executor_identity_ref"],
            ),
        ),
        (
            "neg_provenance_v04_integrity_implies_trust",
            sample_replicated_classical_sufficient_record,
            lambda r: r["provenance"]["scope_of_assertion"].__setitem__(
                "integrity_implies_trust", True
            ),
        ),
        (
            "neg_degenerate_artifact_digest",
            sample_replicated_classical_sufficient_record,
            lambda r: r.__setitem__("artifact_digest", "sha256:" + "0" * 64),
        ),
        (
            "neg_invalid_gregorian_date",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("recorded_at_utc", "2027-02-30T10:15:00Z"),
        ),
        (
            "neg_unknown_extra_property",
            sample_replicated_classical_sufficient_record,
            lambda r: r.__setitem__("tamper_field", "injected"),
        ),
        (
            "neg_trailing_newline_evidence_id",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("evidence_id", f"{r['evidence_id']}\n"),
        ),
        (
            "neg_trailing_newline_artifact_digest",
            sample_replicated_classical_sufficient_record,
            lambda r: r.__setitem__("artifact_digest", f"{r['artifact_digest']}\n"),
        ),
        (
            "neg_trailing_cr_recorded_at_utc",
            sample_single_lab_in_vitro_record,
            lambda r: r.__setitem__("recorded_at_utc", f"{r['recorded_at_utc']}\r"),
        ),
        (
            "neg_trailing_newline_provenance_digest",
            sample_single_lab_in_vitro_record,
            lambda r: r["provenance"].__setitem__(
                "current_record_digest",
                f"{r['provenance']['current_record_digest']}\n",
            ),
        ),
    )

    for label, factory, mutator in negative_cases:
        rec = copy.deepcopy(factory())
        mutator(rec)
        errs = validate_record_2_layers(rec, validator)
        if not errs:
            violations.append(
                Violation(
                    "SELF_TEST_NEGATIVE_ACCEPTED",
                    f"caso negativo {label} deveria ter sido rejeitado em modo fail-closed",
                )
            )

    # Testes negativos do parser JSON estrito
    parser_negative_cases: tuple[tuple[str, str], ...] = (
        ("json_duplicate_key", '{"a": 1, "a": 2}'),
        ("json_nan_constant", '{"score": NaN}'),
        ("json_infinity_constant", '{"score": Infinity}'),
        ("json_root_array", '["not", "object"]'),
    )
    for label, raw_json in parser_negative_cases:
        try:
            loads_strict_json_object(raw_json, label)
        except AacaQnbVerifierError:
            pass
        else:
            violations.append(
                Violation(
                    "SELF_TEST_PARSER_NEGATIVE_ACCEPTED",
                    f"entrada JSON malformada {label} deveria falhar fechado",
                )
            )

    # Testes negativos de mutação de schema (remoção de $ref e adulteração de trava QNB-I08)
    schema_mutation_count = 0
    tampered_ref_schema = copy.deepcopy(evidence_schema)
    tampered_ref_schema["properties"]["provenance"] = {
        "type": "object",
        "additionalProperties": False,
    }
    schema_mutation_count += 1
    if not validate_evidence_schema(tampered_ref_schema, provenance_schema):
        violations.append(
            Violation(
                "SELF_TEST_SCHEMA_MUTATION_ACCEPTED",
                "remoção do $ref AOS-PROVENANCE-001 deveria falhar fechado",
            )
        )

    tampered_lock_schema = copy.deepcopy(evidence_schema)
    tampered_lock_schema["x-arkhe-contract"]["ARCHITECTURE_FREEZE"] = "AUTHORIZED"
    schema_mutation_count += 1
    if not validate_evidence_schema(tampered_lock_schema, provenance_schema):
        violations.append(
            Violation(
                "SELF_TEST_SCHEMA_LOCK_MUTATION_ACCEPTED",
                "adulteração de x-arkhe-contract.ARCHITECTURE_FREEZE deveria falhar fechado",
            )
        )

    total_cases = (
        len(positive_cases)
        + len(negative_cases)
        + len(parser_negative_cases)
        + schema_mutation_count
    )
    summary = {
        "negative_cases": len(negative_cases),
        "parser_negative_cases": len(parser_negative_cases),
        "passed": len(violations) == 0,
        "positive_cases": len(positive_cases),
        "schema_mutation_cases": schema_mutation_count,
        "total_cases": total_cases,
        "violation_count": len(violations),
    }
    return violations, summary


def _format_human_report(report: VerifierReport) -> str:
    lines = [
        f"AACA-QNB Contracts Verifier ({report.mode})",
        f"Status: {report.status} | Verdict: {report.verdict}",
        f"Repo: {report.repo_root}",
    ]
    if report.self_test_summary is not None:
        lines.append(
            f"Self-test: {report.self_test_summary['total_cases']} casos "
            f"(violações={report.self_test_summary['violation_count']})"
        )
    if report.violations:
        lines.append("Violações:")
        for item in report.violations:
            lines.append(f"  - [{item.code}] {item.message}")
    return "\n".join(lines)


def _parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS."
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório arkhe-os (padrão: raiz detectada a partir deste script).",
    )
    parser.add_argument(
        "--check-contracts",
        action="store_true",
        help="Valida o schema AACA-QNB-EVIDENCE-001 e sua composição com AOS-PROVENANCE-001.",
    )
    parser.add_argument(
        "--record",
        type=Path,
        default=None,
        help="Valida um registro JSON aaca.qnb.evidence.v0.1 em 2 camadas fail-closed.",
    )
    parser.add_argument(
        "--self-test",
        action="store_true",
        help="Executa --check-contracts e bateria determinística positiva/negativa em memória.",
    )
    parser.add_argument(
        "--json",
        dest="emit_json",
        action="store_true",
        help="Emite relatório JSON determinístico (sort_keys=True).",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    args = _parse_args(argv)
    repo_root = args.repo_root.resolve()

    run_check = args.check_contracts
    run_record = args.record is not None
    run_selftest = args.self_test
    if not (run_check or run_record or run_selftest):
        run_check = True

    active_modes: list[str] = []
    if run_check or run_selftest:
        active_modes.append("check-contracts")
    if run_record:
        active_modes.append("record")
    if run_selftest:
        active_modes.append("self-test")
    mode_label = "+".join(active_modes)

    violations: list[Violation] = []
    artifacts_meta: list[dict[str, str]] = []
    checks_summary: dict[str, Any] = {}
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    try:
        evidence_schema, evidence_sha = load_strict_json_file(repo_root / EVIDENCE_SCHEMA_REL)
        artifacts_meta.append({"path": EVIDENCE_SCHEMA_REL.as_posix(), "sha256": evidence_sha})

        provenance_schema, provenance_sha = load_strict_json_file(repo_root / PROVENANCE_SCHEMA_REL)
        artifacts_meta.append({"path": PROVENANCE_SCHEMA_REL.as_posix(), "sha256": provenance_sha})

        schema_violations = validate_evidence_schema(evidence_schema, provenance_schema)
        checks_summary["aaca_qnb_evidence_schema"] = {
            "passed": len(schema_violations) == 0,
            "violation_count": len(schema_violations),
        }
        violations.extend(schema_violations)

        validator = build_l1_validator(evidence_schema, provenance_schema)

        if run_record and args.record is not None:
            record_path = args.record.resolve()
            record_obj, record_sha = load_strict_json_file(record_path)
            rec_violations = validate_record_2_layers(record_obj, validator)
            violations.extend(rec_violations)
            record_summary = {
                "evidence_id": record_obj.get("evidence_id"),
                "passed": len(rec_violations) == 0,
                "path": record_path.as_posix(),
                "sha256": record_sha,
                "violation_count": len(rec_violations),
            }

        if run_selftest:
            st_violations, self_test_summary = run_self_test(
                evidence_schema,
                provenance_schema,
                validator,
            )
            violations.extend(st_violations)

    except AacaQnbVerifierError as exc:
        violations.append(Violation(exc.code, exc.message))

    passed = len(violations) == 0
    report = VerifierReport(
        mode=mode_label,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        verdict="VERIFIED_WITHIN_DECLARED_SCOPE" if passed else "INDETERMINATE",
        repo_root=repo_root.as_posix(),
        artifacts=tuple(artifacts_meta),
        checks_summary=checks_summary,
        violations=tuple(violations),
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
