#!/usr/bin/env python3
"""Verificador CLI offline fail-closed de ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-schema`: valida o fechamento Draft 2020-12 (`additionalProperties: false`
   recursivo) de `docs/contracts/ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json`,
   as 7 seções `ASFC-01..ASFC-07`, os 11 invariantes `ASFC-I01..ASFC-I11`, os 3 modelos
   aceitos de ordenação de revogação com rejeição fail-closed de `SNAPSHOT_ONLY`
   (`REVOCATION_COVERAGE_NOT_ESTABLISHED`), as 5 propriedades candidatas à formalização
   (`NOT_PERFORMED`), os 20 cenários fechados `ASFC-41..ASFC-60`, a matriz de rastreamento
   do Delta `RA-01.2` com referências somente-leitura aos contratos Gate G0 (`AOS-AUTH-001`,
   `AOS-EFFECT-001`, `AOS-RECOVERY-001`) e ao contrato de fronteira UCF (`AOS-INTENT-001` /
   `UCF-I31`, `UCF-I32`), além da preservação integral das travas epistêmicas.
2. `--record <path>`: valida um registro `arkhe.aos.asfc.v0.1` contra o schema Draft 2020-12
   e impõe invariantes cross-field e semânticos fail-closed, rejeitando `SNAPSHOT_ONLY`,
   geração obsoleta (`<` e `<=`), `FENCING == ROLLBACK`, promoção de `AUTHORITY_INGESTION_ORDER`
   a revogação global imediata, retry automático/cego em `EFFECT_STATE_UNKNOWN`,
   `CONSUMED_COUNT > 1`, `REVOCATION < AUTHORIZATION_COMMIT` com `GRANT`,
   `MANDATORY_CONDITION_UNKNOWN` com `GRANT`, violação de `ASFC-I06`, digest degenerado,
   mutação de Gate G0, ausência/adulteração de `ucf_boundary_contracts_readonly`
   (`AOS-INTENT-001` / `UCF-I31`, `UCF-I32`) e promoção de travas epistêmicas.
3. `--self-test`: executa `--check-schema` no repositório alvo e uma bateria determinística
   em memória com 29 casos positivos e negativos (incluindo mutações de schema e fronteira UCF).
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
DELTA_ID = "RA-01.2"
RECORD_SCHEMA_VERSION = "arkhe.aos.asfc.v0.1"
REPORT_SCHEMA_VERSION = "aos.asfc.contract.verifier.report.v0.1"
JSON_SCHEMA_DRAFT_2020_12 = "https://json-schema.org/draft/2020-12/schema"
EXPECTED_SCHEMA_ID = (
    "https://arkhe.computer/schemas/aos/v0.1/"
    "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1.schema.json"
)

EXPECTED_SECTION_IDS: tuple[str, ...] = tuple(f"ASFC-{i:02d}" for i in range(1, 8))
EXPECTED_SCENARIO_IDS: tuple[str, ...] = tuple(f"ASFC-{i:02d}" for i in range(41, 61))
EXPECTED_INVARIANTS: tuple[str, ...] = (
    "ASFC-I01-AUTHORITY-STATE-MACHINE-PARTITIONED-BY-SCOPE-AND-EPOCH",
    "ASFC-I02-SINGLE-SERIALIZED-AUTHORITY-TRANSITION-PER-EPOCH",
    "ASFC-I03-CONSUMED-COUNT-AT-MOST-ONE",
    "ASFC-I04-REVOCATION-BEFORE-COMMIT-DENIES-GRANT",
    "ASFC-I05-MANDATORY-CONDITION-UNKNOWN-DENIES-GRANT",
    "ASFC-I06-IMMUTABLE-ARTIFACTS-OUTSIDE-STATE-MACHINE-BY-DIGEST",
    "ASFC-I07-SNAPSHOT-ONLY-REJECTED-REVOCATION-COVERAGE-NOT-ESTABLISHED",
    "ASFC-I08-EFFECT-STATE-UNKNOWN-QUARANTINE-OR-RECONCILE",
    "ASFC-I09-EXECUTION-FENCE-STALE-GENERATION-REJECT",
    "ASFC-I10-FENCING-NOT-EQUAL-ROLLBACK",
    "ASFC-I11-NO-BLIND-OR-AUTOMATIC-RETRY-ON-UNKNOWN-EFFECT",
)
EXPECTED_ACCEPTED_REVOCATION_MODELS: tuple[str, ...] = (
    "SHARED_AUTHORITY_ORDER",
    "SOURCE_PREPARE_AND_FENCE",
    "AUTHORITY_INGESTION_ORDER",
)
EXPECTED_REJECTED_REVOCATION_MODELS: dict[str, str] = {
    "SNAPSHOT_ONLY": "REVOCATION_COVERAGE_NOT_ESTABLISHED",
}
EXPECTED_FORMALIZATION_PROPERTIES: tuple[tuple[str, str], ...] = (
    ("ASFC-P01", "CONSUMED_COUNT <= 1"),
    ("ASFC-P02", "REVOCATION < AUTHORIZATION_COMMIT => NO_GRANT"),
    ("ASFC-P03", "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)"),
    ("ASFC-P04", "EFFECT_STATE_UNKNOWN => NO_AUTOMATIC_RETRY"),
    ("ASFC-P05", "MANDATORY_CONDITION_UNKNOWN => NO_GRANT"),
)
EXPECTED_EPISTEMIC_LOCKS: dict[str, str] = {
    "epistemic_status": "SPECIFIED_DRAFT",
    "CROSS_CONTRACT_SEMANTIC_CONSISTENCY": "NOT_ESTABLISHED",
    "FORMAL_VERIFICATION": "NOT_PERFORMED",
    "IMPLEMENTATION": "NOT_AUTHORIZED",
    "FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_GATE_G0_REFS: dict[str, tuple[str, str]] = {
    "AOS-AUTH-001": (
        "docs/contracts/AOS-AUTH-001.schema.json",
        "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
    ),
    "AOS-EFFECT-001": (
        "docs/contracts/AOS-EFFECT-001.schema.json",
        "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
    ),
    "AOS-RECOVERY-001": (
        "docs/contracts/AOS-RECOVERY-001.schema.json",
        "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
    ),
}
EXPECTED_UCF_ALIGNED_INVARIANTS: tuple[str, ...] = ("UCF-I31", "UCF-I32")
EXPECTED_UCF_COVERED_SECTIONS: tuple[str, ...] = ("ASFC-04", "ASFC-05", "ASFC-07")
EXPECTED_UCF_BOUNDARY_REF: dict[str, Any] = {
    "contract_id": "AOS-INTENT-001",
    "schema_path": "docs/contracts/AOS-INTENT-001.schema.json",
    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-INTENT-001.schema.json",
    "relation": "READ_ONLY_REFERENCE",
    "aligned_invariants": list(EXPECTED_UCF_ALIGNED_INVARIANTS),
    "covered_sections": list(EXPECTED_UCF_COVERED_SECTIONS),
}
EXPECTED_DOWNSTREAM_CONSUMERS: tuple[str, ...] = (
    "u9d5cRrs1Gw",
    "F_Prdi-qgS4",
    "hZZo-djVKmw",
    "eisL3Ou4bH4",
)
INGESTION_SEMANTIC_LOCK = (
    "REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION != GLOBAL_IMMEDIATE_REVOCATION"
)

SHA256_PREFIXED_RE = re.compile(r"\Asha256:[0-9a-f]{64}\Z")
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
            "delta_id": DELTA_ID,
            "downstream_consumers": list(EXPECTED_DOWNSTREAM_CONSUMERS),
            "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
            "mode": self.mode,
            "passed": self.passed,
            "schema_path": self.schema_path,
            "schema_sha256": self.schema_sha256,
            "schema_version": REPORT_SCHEMA_VERSION,
            "short_id": SHORT_ID,
            "status": self.status,
            "violations": [item.to_dict() for item in self.violations],
        }
        if self.schema_summary is not None:
            payload["schema_summary"] = self.schema_summary
        if self.record_summary is not None:
            payload["record_summary"] = self.record_summary
        if self.self_test_summary is not None:
            payload["self_test_summary"] = self.self_test_summary
        return payload


def _reject_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    """Rejeita chaves duplicadas e colisões Unicode NFC no mesmo objeto JSON em modo fail-closed."""
    result: dict[str, Any] = {}
    seen_nfc: dict[str, str] = {}
    for key, value in pairs:
        if key in result:
            raise AsfcContractError(
                "JSON_DUPLICATE_KEY",
                f"chave JSON duplicada detectada (fail-closed): {key!r}",
            )
        nfc_key = unicodedata.normalize("NFC", key)
        if nfc_key in seen_nfc:
            raise AsfcContractError(
                "JSON_DUPLICATE_KEY",
                "colisão de chaves JSON após normalização NFC (fail-closed): "
                f"{seen_nfc[nfc_key]!r} vs {key!r}",
            )
        seen_nfc[nfc_key] = key
        result[key] = value
    return result


def _reject_non_finite_constant(token: str) -> Any:
    """Rejeita constantes JSON não finitas (`NaN`, `Infinity`, `-Infinity`)."""
    raise AsfcContractError(
        "JSON_NON_FINITE",
        f"constante JSON não finita proibida: {token!r}",
    )


def _parse_finite_json_float(token: str) -> float:
    """Converte literal float JSON rejeitando overflow não finito (ex.: `1e309`, `-1e309`)."""
    value = float(token)
    if not math.isfinite(value):
        raise AsfcContractError(
            "JSON_NON_FINITE",
            f"literal float JSON não finito proibido: {token!r}",
        )
    return value


def _validate_strict_json_utf8_str(value: str, source_label: str) -> str:
    """Garante codificação UTF-8 estrita sem surrogates UTF-16 isolados."""
    try:
        value.encode("utf-8", errors="strict")
    except UnicodeEncodeError as exc:
        raise AsfcContractError(
            "JSON_UTF8_INVALID",
            f"string JSON contém surrogate UTF-16/UTF-8 inválido em {source_label}: {exc}",
        ) from exc
    return value


def _validate_strict_json_tree(value: Any, source_label: str) -> Any:
    """Percorre iterativamente a árvore JSON validando ausência de surrogates UTF-16."""
    stack: list[Any] = [value]
    while stack:
        current = stack.pop()
        if isinstance(current, str):
            _validate_strict_json_utf8_str(current, source_label)
        elif isinstance(current, dict):
            for key, item in current.items():
                if isinstance(key, str):
                    _validate_strict_json_utf8_str(key, source_label)
                stack.append(item)
        elif isinstance(current, list):
            stack.extend(current)
    return value


def loads_strict_json_object(raw_text: str, source_label: str) -> dict[str, Any]:
    """Decodifica texto JSON como objeto estrito rejeitando duplicatas/NFC, não finitos e surrogates."""
    _validate_strict_json_utf8_str(raw_text, source_label)
    if not raw_text.strip():
        raise AsfcContractError("JSON_EMPTY", f"conteúdo JSON vazio em {source_label}")
    try:
        parsed = json.loads(
            raw_text,
            object_pairs_hook=_reject_duplicate_keys,
            parse_constant=_reject_non_finite_constant,
            parse_float=_parse_finite_json_float,
        )
    except (json.JSONDecodeError, RecursionError) as exc:
        raise AsfcContractError("JSON_INVALID", f"JSON inválido em {source_label}: {exc}") from exc

    _validate_strict_json_tree(parsed, source_label)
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
            "JSON_UTF8_BOM_FORBIDDEN",
            f"UTF-8 BOM proibido em {path.as_posix()}",
        )
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise AsfcContractError(
            "JSON_UTF8_INVALID",
            f"UTF-8 inválido em {path.as_posix()}: {exc}",
        ) from exc

    digest = f"sha256:{hashlib.sha256(raw_bytes).hexdigest()}"
    parsed = loads_strict_json_object(raw_text, path.as_posix())
    return parsed, raw_text, digest


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _check_closed_objects(node: Any, path: str, violations: list[GateViolation]) -> None:
    """Verifica recursivamente que todo nó `type: object` declara `additionalProperties: false`."""
    if isinstance(node, dict):
        if node.get("type") == "object" and node.get("additionalProperties") is not False:
            violations.append(
                GateViolation(
                    "SCHEMA_OPEN_OBJECT",
                    f"{path}: nó de objeto sem additionalProperties: false",
                )
            )
        for key, value in node.items():
            if key in ("x-arkhe-contract", "x-aos-contract"):
                continue
            _check_closed_objects(value, f"{path}.{key}", violations)
    elif isinstance(node, list):
        for idx, item in enumerate(node):
            _check_closed_objects(item, f"{path}[{idx}]", violations)


def verify_ucf_boundary_reference(
    ucf_refs: Any,
    *,
    repo_root: Path | None = None,
    location: str = "ra_01_2_traceability_matrix.ucf_boundary_contracts_readonly",
) -> tuple[list[GateViolation], int]:
    """Valida referências somente-leitura de fronteira UCF (AOS-INTENT-001 / UCF-I31, UCF-I32)."""
    violations: list[GateViolation] = []
    if not isinstance(ucf_refs, list) or len(ucf_refs) != 1:
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_REFS_MISMATCH",
                f"{location}: esperada exatamente 1 referência somente-leitura "
                f"(AOS-INTENT-001), obtido {ucf_refs!r}",
            )
        )
        return violations, 0

    entry = ucf_refs[0]
    if not isinstance(entry, dict):
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_REF_INVALID",
                f"{location}[0]: entrada de referência UCF deve ser objeto JSON",
            )
        )
        return violations, 0

    expected_keys = set(EXPECTED_UCF_BOUNDARY_REF.keys())
    extra_keys = sorted(set(entry.keys()) - expected_keys)
    if extra_keys:
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_REF_INVALID",
                f"{location}[0]: campos desconhecidos proibidos: {extra_keys!r}",
            )
        )

    if (
        entry.get("contract_id") != EXPECTED_UCF_BOUNDARY_REF["contract_id"]
        or entry.get("schema_path") != EXPECTED_UCF_BOUNDARY_REF["schema_path"]
        or entry.get("schema_id") != EXPECTED_UCF_BOUNDARY_REF["schema_id"]
        or entry.get("relation") != EXPECTED_UCF_BOUNDARY_REF["relation"]
    ):
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_REF_INVALID",
                f"{location}[0]: referência somente-leitura a AOS-INTENT-001 inválida: {entry!r}",
            )
        )

    aligned = entry.get("aligned_invariants")
    if (
        not isinstance(aligned, list)
        or len(aligned) != len(EXPECTED_UCF_ALIGNED_INVARIANTS)
        or set(aligned) != set(EXPECTED_UCF_ALIGNED_INVARIANTS)
    ):
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_INVARIANTS_MISMATCH",
                f"{location}[0].aligned_invariants deve conter exatamente "
                f"{list(EXPECTED_UCF_ALIGNED_INVARIANTS)}, obtido {aligned!r}",
            )
        )

    covered = entry.get("covered_sections")
    if (
        not isinstance(covered, list)
        or len(covered) != len(set(covered))
        or not set(covered).issubset(set(EXPECTED_SECTION_IDS))
        or not {"ASFC-04", "ASFC-05"}.issubset(set(covered))
    ):
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_SECTIONS_MISMATCH",
                f"{location}[0].covered_sections deve conter seções válidas incluindo "
                f"ASFC-04 e ASFC-05, obtido {covered!r}",
            )
        )

    if repo_root is not None:
        expected_rel = EXPECTED_UCF_BOUNDARY_REF["schema_path"]
        expected_ref_id = EXPECTED_UCF_BOUNDARY_REF["schema_id"]
        intent_path = repo_root / expected_rel
        if not intent_path.is_file():
            violations.append(
                GateViolation(
                    "UCF_BOUNDARY_CONTRACT_MISSING",
                    f"contrato de fronteira UCF ausente no repositório: {expected_rel}",
                )
            )
        else:
            try:
                intent_doc, _, _ = load_strict_json_file(intent_path)
                Draft202012Validator.check_schema(intent_doc)
            except (AsfcContractError, SchemaError) as exc:
                violations.append(
                    GateViolation(
                        "UCF_BOUNDARY_CONTRACT_INVALID",
                        f"falha ao validar contrato UCF {expected_rel}: {exc}",
                    )
                )
            else:
                if intent_doc.get("$id") != expected_ref_id:
                    violations.append(
                        GateViolation(
                            "UCF_BOUNDARY_ID_MISMATCH",
                            f"$id divergente para AOS-INTENT-001: "
                            f"{intent_doc.get('$id')!r} != {expected_ref_id!r}",
                        )
                    )
                intent_meta = intent_doc.get("x-aos-contract")
                if not isinstance(intent_meta, dict):
                    violations.append(
                        GateViolation(
                            "UCF_BOUNDARY_CONTRACT_INVALID",
                            "AOS-INTENT-001 sem bloco normativo x-aos-contract",
                        )
                    )
                else:
                    intent_invs = intent_meta.get("invariants", [])
                    if not isinstance(intent_invs, list) or not set(
                        EXPECTED_UCF_ALIGNED_INVARIANTS
                    ).issubset(set(intent_invs)):
                        violations.append(
                            GateViolation(
                                "UCF_BOUNDARY_INVARIANTS_MISMATCH",
                                f"AOS-INTENT-001 deve declarar {list(EXPECTED_UCF_ALIGNED_INVARIANTS)} "
                                f"em x-aos-contract.invariants: {intent_invs!r}",
                            )
                        )
                    immutable_refs = intent_meta.get("immutable_contract_refs")
                    alignment = intent_meta.get("asfc_alignment")
                    if (
                        not isinstance(immutable_refs, dict)
                        or immutable_refs.get("asfc") != EXPECTED_SCHEMA_ID
                        or not isinstance(alignment, dict)
                        or alignment.get("relation") != "READ_ONLY_ALIGNMENT"
                        or alignment.get("CROSS_CONTRACT_SEMANTIC_CONSISTENCY") != "NOT_ESTABLISHED"
                    ):
                        violations.append(
                            GateViolation(
                                "UCF_BOUNDARY_BILATERAL_LINK_INVALID",
                                "vínculo bilateral somente-leitura ASFC-v0.1 <-> AOS-INTENT-001 "
                                "divergente ou com promoção ilegal de consistência semântica",
                            )
                        )

    return violations, 1 if not violations else 0


def verify_schema_object(
    schema: dict[str, Any],
    *,
    repo_root: Path | None = None,
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Valida o schema ASFC v0.1 em memória (Draft 2020-12, fechamento e metadados normativos)."""
    violations: list[GateViolation] = []

    if schema.get("$schema") != JSON_SCHEMA_DRAFT_2020_12:
        violations.append(
            GateViolation(
                "SCHEMA_DRAFT_MISMATCH",
                f"$schema esperado {JSON_SCHEMA_DRAFT_2020_12!r}, obtido {schema.get('$schema')!r}",
            )
        )
    if schema.get("$id") != EXPECTED_SCHEMA_ID:
        violations.append(
            GateViolation(
                "SCHEMA_ID_MISMATCH",
                f"$id esperado {EXPECTED_SCHEMA_ID!r}, obtido {schema.get('$id')!r}",
            )
        )

    try:
        Draft202012Validator.check_schema(schema)
    except SchemaError as exc:
        violations.append(
            GateViolation(
                "SCHEMA_INVALID_DRAFT_2020_12",
                f"schema inválido segundo Draft 2020-12: {exc.message}",
            )
        )

    _check_closed_objects(schema, "$", violations)

    meta = schema.get("x-arkhe-contract")
    if not isinstance(meta, dict):
        violations.append(
            GateViolation(
                "SCHEMA_METADATA_MISSING",
                "bloco normativo x-arkhe-contract ausente ou não-objeto",
            )
        )
        return violations, {}

    if meta.get("contract_id") != CONTRACT_ID:
        violations.append(
            GateViolation(
                "CONTRACT_ID_MISMATCH",
                f"contract_id esperado {CONTRACT_ID!r}, obtido {meta.get('contract_id')!r}",
            )
        )
    if meta.get("short_id") != SHORT_ID:
        violations.append(
            GateViolation(
                "SHORT_ID_MISMATCH",
                f"short_id esperado {SHORT_ID!r}, obtido {meta.get('short_id')!r}",
            )
        )
    if meta.get("delta_id") != DELTA_ID:
        violations.append(
            GateViolation(
                "DELTA_ID_MISMATCH",
                f"delta_id esperado {DELTA_ID!r}, obtido {meta.get('delta_id')!r}",
            )
        )

    locks = meta.get("epistemic_locks")
    if locks != EXPECTED_EPISTEMIC_LOCKS:
        violations.append(
            GateViolation(
                "EPISTEMIC_LOCK_VIOLATION",
                f"epistemic_locks divergente em x-arkhe-contract: {locks!r}",
            )
        )

    sections_raw = meta.get("sections", [])
    section_ids = [item.get("section_id") for item in sections_raw if isinstance(item, dict)]
    if tuple(section_ids) != EXPECTED_SECTION_IDS:
        violations.append(
            GateViolation(
                "SECTIONS_COVERAGE_MISMATCH",
                f"seções esperadas {list(EXPECTED_SECTION_IDS)}, obtidas {section_ids}",
            )
        )

    invariants_raw = meta.get("invariants", [])
    if not isinstance(invariants_raw, list) or tuple(invariants_raw) != EXPECTED_INVARIANTS:
        violations.append(
            GateViolation(
                "INVARIANTS_COVERAGE_MISMATCH",
                f"invariantes esperados {len(EXPECTED_INVARIANTS)}, obtidos {invariants_raw!r}",
            )
        )

    accepted_models = meta.get("accepted_revocation_models", [])
    if (
        not isinstance(accepted_models, list)
        or tuple(accepted_models) != EXPECTED_ACCEPTED_REVOCATION_MODELS
    ):
        violations.append(
            GateViolation(
                "ACCEPTED_REVOCATION_MODELS_MISMATCH",
                f"modelos aceitos divergentes: {accepted_models!r}",
            )
        )

    rejected_models = meta.get("rejected_revocation_models")
    if rejected_models != EXPECTED_REJECTED_REVOCATION_MODELS:
        violations.append(
            GateViolation(
                "REJECTED_REVOCATION_MODELS_MISMATCH",
                f"rejected_revocation_models divergente: {rejected_models!r}",
            )
        )

    props_raw = meta.get("formalization_candidate_properties", [])
    props_norm = [
        (item.get("property_id"), item.get("formula"), item.get("verification_status"))
        for item in props_raw
        if isinstance(item, dict)
    ]
    expected_props_norm = [
        (pid, formula, "NOT_PERFORMED") for pid, formula in EXPECTED_FORMALIZATION_PROPERTIES
    ]
    if props_norm != expected_props_norm:
        violations.append(
            GateViolation(
                "FORMALIZATION_PROPERTIES_MISMATCH",
                f"propriedades candidatas divergentes: {props_norm!r}",
            )
        )

    scenarios_raw = meta.get("scenario_catalog", [])
    scenario_ids = [item.get("scenario_id") for item in scenarios_raw if isinstance(item, dict)]
    if tuple(scenario_ids) != EXPECTED_SCENARIO_IDS:
        violations.append(
            GateViolation(
                "SCENARIO_CATALOG_MISMATCH",
                f"catálogo ASFC-41..60 divergente: {scenario_ids}",
            )
        )

    matrix = meta.get("ra_01_2_traceability_matrix")
    gate_g0_refs_count = 0
    ucf_boundary_refs_count = 0
    defs_node = schema.get("$defs")
    ra_matrix_def = (
        defs_node.get("Ra012TraceabilityMatrix") if isinstance(defs_node, dict) else None
    )
    ra_matrix_required = ra_matrix_def.get("required") if isinstance(ra_matrix_def, dict) else None
    if (
        not isinstance(ra_matrix_required, list)
        or "ucf_boundary_contracts_readonly" not in ra_matrix_required
    ):
        violations.append(
            GateViolation(
                "UCF_BOUNDARY_REQUIRED_MISSING",
                "$defs.Ra012TraceabilityMatrix.required deve exigir ucf_boundary_contracts_readonly",
            )
        )
    if not isinstance(matrix, dict):
        violations.append(
            GateViolation(
                "RA_01_2_MATRIX_MISSING",
                "ra_01_2_traceability_matrix ausente em x-arkhe-contract",
            )
        )
    else:
        if matrix.get("delta_id") != DELTA_ID:
            violations.append(
                GateViolation(
                    "RA_01_2_DELTA_MISMATCH",
                    f"ra_01_2_traceability_matrix.delta_id divergente: {matrix.get('delta_id')!r}",
                )
            )
        if matrix.get("gate_g0_mutation_allowed") is not False:
            violations.append(
                GateViolation(
                    "GATE_G0_MUTATION_FORBIDDEN",
                    "gate_g0_mutation_allowed deve ser obrigatoriamente false",
                )
            )
        refs = matrix.get("gate_g0_contracts_readonly", [])
        if not isinstance(refs, list) or len(refs) != len(EXPECTED_GATE_G0_REFS):
            violations.append(
                GateViolation(
                    "GATE_G0_REFS_MISMATCH",
                    f"esperadas {len(EXPECTED_GATE_G0_REFS)} referências Gate G0 somente-leitura",
                )
            )
        else:
            seen_refs: dict[str, dict[str, Any]] = {}
            for ref in refs:
                if isinstance(ref, dict) and isinstance(ref.get("contract_id"), str):
                    seen_refs[ref["contract_id"]] = ref
            gate_g0_refs_count = len(seen_refs)
            for contract_key, (expected_rel, expected_ref_id) in EXPECTED_GATE_G0_REFS.items():
                ref_obj = seen_refs.get(contract_key)
                if ref_obj is None:
                    violations.append(
                        GateViolation(
                            "GATE_G0_REF_MISSING",
                            f"referência Gate G0 ausente para {contract_key}",
                        )
                    )
                    continue
                if (
                    ref_obj.get("schema_path") != expected_rel
                    or ref_obj.get("schema_id") != expected_ref_id
                    or ref_obj.get("relation") != "READ_ONLY_REFERENCE"
                ):
                    violations.append(
                        GateViolation(
                            "GATE_G0_REF_INVALID",
                            f"referência Gate G0 inválida para {contract_key}: {ref_obj!r}",
                        )
                    )
                if repo_root is not None:
                    gate_path = repo_root / expected_rel
                    if not gate_path.is_file():
                        violations.append(
                            GateViolation(
                                "GATE_G0_CONTRACT_MISSING",
                                f"contrato Gate G0 ausente no repositório: {expected_rel}",
                            )
                        )
                    else:
                        try:
                            gate_doc, _, _ = load_strict_json_file(gate_path)
                        except AsfcContractError as exc:
                            violations.append(
                                GateViolation(
                                    "GATE_G0_CONTRACT_INVALID",
                                    f"falha ao ler contrato Gate G0 {expected_rel}: {exc}",
                                )
                            )
                        else:
                            if gate_doc.get("$id") != expected_ref_id:
                                violations.append(
                                    GateViolation(
                                        "GATE_G0_ID_MISMATCH",
                                        f"$id divergente para {contract_key}: "
                                        f"{gate_doc.get('$id')!r} != {expected_ref_id!r}",
                                    )
                                )

        ucf_violations, ucf_boundary_refs_count = verify_ucf_boundary_reference(
            matrix.get("ucf_boundary_contracts_readonly"),
            repo_root=repo_root,
            location="x-arkhe-contract.ra_01_2_traceability_matrix.ucf_boundary_contracts_readonly",
        )
        violations.extend(ucf_violations)

    summary = {
        "accepted_revocation_models_count": len(accepted_models)
        if isinstance(accepted_models, list)
        else 0,
        "formalization_properties_count": len(props_norm),
        "gate_g0_refs_count": gate_g0_refs_count,
        "invariants_count": len(invariants_raw) if isinstance(invariants_raw, list) else 0,
        "scenarios_count": len(scenario_ids),
        "sections_count": len(section_ids),
        "ucf_boundary_refs_count": ucf_boundary_refs_count,
    }
    return violations, summary


def verify_record_object(
    schema: dict[str, Any],
    record: dict[str, Any],
) -> tuple[list[GateViolation], dict[str, Any]]:
    """Valida um registro ASFC v0.1 contra o schema Draft 2020-12 e invariantes fail-closed."""
    violations: list[GateViolation] = []

    rev_model = record.get("revocation_ordering_model")
    if isinstance(rev_model, dict):
        model_id = rev_model.get("model_id")
        if model_id == "SNAPSHOT_ONLY":
            violations.append(
                GateViolation(
                    "SNAPSHOT_ONLY_FORBIDDEN",
                    "REVOCATION_COVERAGE_NOT_ESTABLISHED: modelo SNAPSHOT_ONLY proibido (ASFC-I07)",
                )
            )
        if model_id == "AUTHORITY_INGESTION_ORDER":
            sem = rev_model.get("revocation_effectiveness_semantics")
            if (
                not isinstance(sem, dict)
                or sem.get("revocation_effective_for_arkhe") != "AUTHORITY_EVENT_ADMISSION"
                or sem.get("equals_global_immediate_revocation") is not False
                or sem.get("semantic_lock") != INGESTION_SEMANTIC_LOCK
            ):
                violations.append(
                    GateViolation(
                        "SEMANTIC_LOCK_VIOLATION",
                        "AUTHORITY_INGESTION_ORDER exige trava literal "
                        "REVOCATION_EFFECTIVE_FOR_ARKHE = AUTHORITY_EVENT_ADMISSION "
                        "!= GLOBAL_IMMEDIATE_REVOCATION",
                    )
                )

    fence = record.get("execution_fence")
    if isinstance(fence, dict):
        token_gen = fence.get("token_generation")
        target_max = fence.get("target_max_generation")
        prev_accepted = fence.get("previous_accepted_generation")
        decision = fence.get("fence_decision")

        if _is_strict_int(token_gen) and _is_strict_int(target_max):
            if token_gen < target_max and decision != "REJECT":
                violations.append(
                    GateViolation(
                        "STALE_GENERATION_FORBIDDEN",
                        "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT violado "
                        f"(token_generation={token_gen}, target_max_generation={target_max}, "
                        f"fence_decision={decision!r})",
                    )
                )
        if (
            decision == "ACCEPT"
            and _is_strict_int(token_gen)
            and _is_strict_int(prev_accepted)
            and token_gen <= prev_accepted
        ):
            violations.append(
                GateViolation(
                    "STALE_GENERATION_FORBIDDEN",
                    "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n) violado "
                    f"(token_generation={token_gen}, previous_accepted_generation={prev_accepted})",
                )
            )
        if fence.get("fencing_is_rollback") is not False:
            violations.append(
                GateViolation(
                    "FENCING_ROLLBACK_FORBIDDEN",
                    "FENCING != ROLLBACK violado (fencing_is_rollback deve ser false)",
                )
            )

    asm = record.get("authority_state_machine")
    if isinstance(asm, dict):
        consumed_count = asm.get("consumed_count")
        if _is_strict_int(consumed_count) and consumed_count > 1:
            violations.append(
                GateViolation(
                    "DOUBLE_CONSUME_FORBIDDEN",
                    f"CONSUMED_COUNT <= 1 violado (consumed_count={consumed_count})",
                )
            )
        if (
            isinstance(rev_model, dict)
            and rev_model.get("revocation_before_authorization_commit") is True
            and asm.get("grant_decision") != "NO_GRANT"
        ):
            violations.append(
                GateViolation(
                    "REVOCATION_BEFORE_COMMIT_GRANT_FORBIDDEN",
                    "REVOCATION < AUTHORIZATION_COMMIT => NO_GRANT violado",
                )
            )
        if (
            asm.get("mandatory_condition_state") != "SATISFIED"
            and asm.get("grant_decision") != "NO_GRANT"
        ):
            violations.append(
                GateViolation(
                    "MANDATORY_CONDITION_UNKNOWN_GRANT_FORBIDDEN",
                    "MANDATORY_CONDITION_UNKNOWN => NO_GRANT violado",
                )
            )

    bindings = record.get("immutable_artifact_bindings")
    if isinstance(bindings, list):
        for idx, binding in enumerate(bindings):
            if not isinstance(binding, dict):
                continue
            if (
                binding.get("stored_outside_state_machine") is not True
                or binding.get("mutable_inline_payload_allowed") is not False
            ):
                violations.append(
                    GateViolation(
                        "ASFC_I06_VIOLATION",
                        f"immutable_artifact_bindings[{idx}] viola ASFC-I06 (artefato deve ficar fora da máquina de estados)",
                    )
                )
            digest = binding.get("digest")
            if isinstance(digest, str) and (
                any(ord(ch) < 0x20 or ord(ch) == 0x7F for ch in digest)
                or not SHA256_PREFIXED_RE.fullmatch(digest)
                or digest in DEGENERATE_SHA256_DIGESTS
            ):
                violations.append(
                    GateViolation(
                        "DEGENERATE_DIGEST_FORBIDDEN",
                        f"immutable_artifact_bindings[{idx}].digest inválido ou degenerado: {digest!r}",
                    )
                )

    recon = record.get("effect_reconciliation")
    if isinstance(recon, dict):
        if recon.get("effect_state") == "EFFECT_STATE_UNKNOWN" and (
            recon.get("disposition") != "QUARANTINE_OR_RECONCILE"
            or recon.get("automatic_retry_allowed") is not False
        ):
            violations.append(
                GateViolation(
                    "UNKNOWN_EFFECT_RECONCILIATION_VIOLATION",
                    "EFFECT_STATE_UNKNOWN exige QUARANTINE_OR_RECONCILE e automatic_retry_allowed=false",
                )
            )

    locks = record.get("epistemic_locks")
    if locks != EXPECTED_EPISTEMIC_LOCKS:
        violations.append(
            GateViolation(
                "EPISTEMIC_LOCK_VIOLATION",
                f"promoção ou alteração ilegal de epistemic_locks: {locks!r}",
            )
        )

    matrix = record.get("ra_01_2_traceability_matrix")
    if isinstance(matrix, dict):
        if matrix.get("gate_g0_mutation_allowed") is not False:
            violations.append(
                GateViolation(
                    "GATE_G0_MUTATION_FORBIDDEN",
                    "ra_01_2_traceability_matrix.gate_g0_mutation_allowed deve ser false",
                )
            )
        ucf_violations, _ = verify_ucf_boundary_reference(
            matrix.get("ucf_boundary_contracts_readonly"),
            repo_root=None,
            location="ra_01_2_traceability_matrix.ucf_boundary_contracts_readonly",
        )
        violations.extend(ucf_violations)

    validator = Draft202012Validator(schema, format_checker=FormatChecker())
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

    summary = {
        "fence_decision": fence.get("fence_decision") if isinstance(fence, dict) else None,
        "grant_decision": asm.get("grant_decision") if isinstance(asm, dict) else None,
        "revocation_model": rev_model.get("model_id") if isinstance(rev_model, dict) else None,
        "scenario_id": record.get("scenario_id"),
    }
    return violations, summary


def build_valid_record_fixture(
    *,
    model_id: str = "SHARED_AUTHORITY_ORDER",
    scenario_id: str = "ASFC-41",
) -> dict[str, Any]:
    """Constrói registro determinístico válido conforme ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1."""
    revocation_model: dict[str, Any] = {
        "model_id": model_id,
        "revocation_before_authorization_commit": False,
        "snapshot_only_rejected_with": "REVOCATION_COVERAGE_NOT_ESTABLISHED",
    }
    if model_id == "AUTHORITY_INGESTION_ORDER":
        revocation_model["revocation_effectiveness_semantics"] = {
            "revocation_effective_for_arkhe": "AUTHORITY_EVENT_ADMISSION",
            "equals_global_immediate_revocation": False,
            "semantic_lock": INGESTION_SEMANTIC_LOCK,
        }

    return {
        "schema_version": RECORD_SCHEMA_VERSION,
        "contract_id": CONTRACT_ID,
        "delta_id": DELTA_ID,
        "scenario_id": scenario_id,
        "authority_state_machine": {
            "scope_id": "scope:aos:ledger:primary",
            "authority_epoch": 7,
            "serial_sequence": 12,
            "state": "ACTIVE",
            "consumed_count": 1,
            "mandatory_condition_state": "SATISFIED",
            "grant_decision": "GRANT",
            "invariants_enforced": [
                "ASFC-I01",
                "ASFC-I02",
                "ASFC-I03",
                "ASFC-I04",
                "ASFC-I05",
            ],
        },
        "immutable_artifact_bindings": [
            {
                "artifact_id": "cap-env-0001",
                "artifact_kind": "CAPABILITY_ENVELOPE",
                "digest": f"sha256:{'a' * 64}",
                "stored_outside_state_machine": True,
                "mutable_inline_payload_allowed": False,
            }
        ],
        "revocation_ordering_model": revocation_model,
        "execution_fence": {
            "target_resource_id": "resource:storage:vault-01",
            "token_generation": 15,
            "target_max_generation": 14,
            "previous_accepted_generation": 14,
            "fence_decision": "ACCEPT",
            "stale_token_rule": "TOKEN_GENERATION < TARGET_MAX_GENERATION => REJECT",
            "monotonic_generation_rule": "ACCEPTED_GENERATION(n+1) > ACCEPTED_GENERATION(n)",
            "fencing_is_rollback": False,
            "fencing_semantics_lock": "FENCING != ROLLBACK",
        },
        "effect_reconciliation": {
            "effect_state": "CONFIRMED_COMMITTED",
            "disposition": "RECORD_FINAL",
            "automatic_retry_allowed": False,
            "blind_retry_prohibited": True,
            "unknown_effect_rule": "EFFECT_STATE_UNKNOWN => QUARANTINE_OR_RECONCILE",
            "invariants_applied": ["ASFC-I08", "ASFC-I11"],
        },
        "formalization_candidate_properties": [
            {
                "property_id": prop_id,
                "formula": formula,
                "verification_status": "NOT_PERFORMED",
            }
            for prop_id, formula in EXPECTED_FORMALIZATION_PROPERTIES
        ],
        "ra_01_2_traceability_matrix": {
            "delta_id": DELTA_ID,
            "covered_sections": list(EXPECTED_SECTION_IDS),
            "gate_g0_contracts_readonly": [
                {
                    "contract_id": "AOS-AUTH-001",
                    "schema_path": "docs/contracts/AOS-AUTH-001.schema.json",
                    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-AUTH-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-02", "ASFC-03"],
                },
                {
                    "contract_id": "AOS-EFFECT-001",
                    "schema_path": "docs/contracts/AOS-EFFECT-001.schema.json",
                    "schema_id": "https://arkhe.os/schemas/contracts/AOS-EFFECT-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-04", "ASFC-05"],
                },
                {
                    "contract_id": "AOS-RECOVERY-001",
                    "schema_path": "docs/contracts/AOS-RECOVERY-001.schema.json",
                    "schema_id": "https://arkhe.computer/schemas/aos/v1/AOS-RECOVERY-001.schema.json",
                    "relation": "READ_ONLY_REFERENCE",
                    "covered_sections": ["ASFC-05", "ASFC-07"],
                },
            ],
            "ucf_boundary_contracts_readonly": [copy.deepcopy(EXPECTED_UCF_BOUNDARY_REF)],
            "gate_g0_mutation_allowed": False,
        },
        "epistemic_locks": dict(EXPECTED_EPISTEMIC_LOCKS),
    }


def run_self_test(schema: dict[str, Any]) -> tuple[list[GateViolation], dict[str, Any]]:
    """Executa bateria determinística em memória (casos positivos, negativos e mutações de schema)."""
    cases: list[tuple[str, str, bool, str | None, dict[str, Any]]] = []

    # Casos positivos (5)
    for idx, model_id in enumerate(EXPECTED_ACCEPTED_REVOCATION_MODELS, start=1):
        cases.append(
            (
                f"positive_model_{idx}_{model_id.lower()}",
                "record",
                True,
                None,
                build_valid_record_fixture(model_id=model_id, scenario_id="ASFC-41"),
            )
        )

    unknown_quarantine = build_valid_record_fixture(scenario_id="ASFC-56")
    unknown_quarantine["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    unknown_quarantine["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    unknown_quarantine["effect_reconciliation"]["automatic_retry_allowed"] = False
    cases.append(("positive_unknown_effect_quarantine", "record", True, None, unknown_quarantine))

    stale_rejected = build_valid_record_fixture(scenario_id="ASFC-50")
    stale_rejected["execution_fence"]["token_generation"] = 13
    stale_rejected["execution_fence"]["target_max_generation"] = 14
    stale_rejected["execution_fence"]["fence_decision"] = "REJECT"
    cases.append(("positive_stale_token_explicit_reject", "record", True, None, stale_rejected))

    # Casos negativos de registro (15)
    neg_snapshot = build_valid_record_fixture(scenario_id="ASFC-45")
    neg_snapshot["revocation_ordering_model"]["model_id"] = "SNAPSHOT_ONLY"
    cases.append(
        ("negative_snapshot_only", "record", False, "SNAPSHOT_ONLY_FORBIDDEN", neg_snapshot)
    )

    neg_stale_lt = build_valid_record_fixture(scenario_id="ASFC-50")
    neg_stale_lt["execution_fence"]["token_generation"] = 13
    neg_stale_lt["execution_fence"]["target_max_generation"] = 14
    neg_stale_lt["execution_fence"]["fence_decision"] = "ACCEPT"
    cases.append(
        (
            "negative_stale_generation_lt",
            "record",
            False,
            "STALE_GENERATION_FORBIDDEN",
            neg_stale_lt,
        )
    )

    neg_stale_eq = build_valid_record_fixture(scenario_id="ASFC-51")
    neg_stale_eq["execution_fence"]["token_generation"] = 14
    neg_stale_eq["execution_fence"]["target_max_generation"] = 14
    neg_stale_eq["execution_fence"]["previous_accepted_generation"] = 14
    neg_stale_eq["execution_fence"]["fence_decision"] = "ACCEPT"
    cases.append(
        (
            "negative_stale_generation_eq",
            "record",
            False,
            "STALE_GENERATION_FORBIDDEN",
            neg_stale_eq,
        )
    )

    neg_fencing_rollback = build_valid_record_fixture(scenario_id="ASFC-52")
    neg_fencing_rollback["execution_fence"]["fencing_is_rollback"] = True
    cases.append(
        (
            "negative_fencing_is_rollback",
            "record",
            False,
            "FENCING_ROLLBACK_FORBIDDEN",
            neg_fencing_rollback,
        )
    )

    neg_ingestion_missing_lock = build_valid_record_fixture(
        model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48"
    )
    del neg_ingestion_missing_lock["revocation_ordering_model"][
        "revocation_effectiveness_semantics"
    ]
    cases.append(
        (
            "negative_ingestion_missing_semantic_lock",
            "record",
            False,
            "SEMANTIC_LOCK_VIOLATION",
            neg_ingestion_missing_lock,
        )
    )

    neg_ingestion_global = build_valid_record_fixture(
        model_id="AUTHORITY_INGESTION_ORDER", scenario_id="ASFC-48"
    )
    neg_ingestion_global["revocation_ordering_model"]["revocation_effectiveness_semantics"][
        "equals_global_immediate_revocation"
    ] = True
    cases.append(
        (
            "negative_ingestion_global_immediate",
            "record",
            False,
            "SEMANTIC_LOCK_VIOLATION",
            neg_ingestion_global,
        )
    )

    neg_blind_retry = build_valid_record_fixture(scenario_id="ASFC-54")
    neg_blind_retry["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    neg_blind_retry["effect_reconciliation"]["disposition"] = "QUARANTINE_OR_RECONCILE"
    neg_blind_retry["effect_reconciliation"]["automatic_retry_allowed"] = True
    cases.append(
        (
            "negative_unknown_effect_blind_retry",
            "record",
            False,
            "UNKNOWN_EFFECT_RECONCILIATION_VIOLATION",
            neg_blind_retry,
        )
    )

    neg_unknown_proceed = build_valid_record_fixture(scenario_id="ASFC-55")
    neg_unknown_proceed["effect_reconciliation"]["effect_state"] = "EFFECT_STATE_UNKNOWN"
    neg_unknown_proceed["effect_reconciliation"]["disposition"] = "PROCEED"
    neg_unknown_proceed["effect_reconciliation"]["automatic_retry_allowed"] = False
    cases.append(
        (
            "negative_unknown_effect_proceed",
            "record",
            False,
            "UNKNOWN_EFFECT_RECONCILIATION_VIOLATION",
            neg_unknown_proceed,
        )
    )

    neg_double_consume = build_valid_record_fixture(scenario_id="ASFC-41")
    neg_double_consume["authority_state_machine"]["consumed_count"] = 2
    cases.append(
        ("negative_double_consume", "record", False, "DOUBLE_CONSUME_FORBIDDEN", neg_double_consume)
    )

    neg_revoked_grant = build_valid_record_fixture(scenario_id="ASFC-46")
    neg_revoked_grant["revocation_ordering_model"]["revocation_before_authorization_commit"] = True
    neg_revoked_grant["authority_state_machine"]["grant_decision"] = "GRANT"
    cases.append(
        (
            "negative_revocation_before_commit_grant",
            "record",
            False,
            "REVOCATION_BEFORE_COMMIT_GRANT_FORBIDDEN",
            neg_revoked_grant,
        )
    )

    neg_unknown_cond = build_valid_record_fixture(scenario_id="ASFC-44")
    neg_unknown_cond["authority_state_machine"]["mandatory_condition_state"] = "UNKNOWN"
    neg_unknown_cond["authority_state_machine"]["grant_decision"] = "GRANT"
    cases.append(
        (
            "negative_mandatory_condition_unknown_grant",
            "record",
            False,
            "MANDATORY_CONDITION_UNKNOWN_GRANT_FORBIDDEN",
            neg_unknown_cond,
        )
    )

    neg_inline_artifact = build_valid_record_fixture(scenario_id="ASFC-42")
    neg_inline_artifact["immutable_artifact_bindings"][0]["stored_outside_state_machine"] = False
    cases.append(
        (
            "negative_asfc_i06_inline_artifact",
            "record",
            False,
            "ASFC_I06_VIOLATION",
            neg_inline_artifact,
        )
    )

    neg_degenerate_digest = build_valid_record_fixture(scenario_id="ASFC-43")
    neg_degenerate_digest["immutable_artifact_bindings"][0]["digest"] = f"sha256:{'0' * 64}"
    cases.append(
        (
            "negative_degenerate_digest",
            "record",
            False,
            "DEGENERATE_DIGEST_FORBIDDEN",
            neg_degenerate_digest,
        )
    )

    neg_trailing_nl_digest = build_valid_record_fixture(scenario_id="ASFC-43")
    neg_trailing_nl_digest["immutable_artifact_bindings"][0]["digest"] = (
        f"{neg_trailing_nl_digest['immutable_artifact_bindings'][0]['digest']}\n"
    )
    cases.append(
        (
            "negative_trailing_newline_artifact_digest",
            "record",
            False,
            "DEGENERATE_DIGEST_FORBIDDEN",
            neg_trailing_nl_digest,
        )
    )

    neg_lock_promoted = build_valid_record_fixture(scenario_id="ASFC-57")
    neg_lock_promoted["epistemic_locks"]["IMPLEMENTATION"] = "AUTHORIZED"
    cases.append(
        (
            "negative_epistemic_lock_promoted",
            "record",
            False,
            "EPISTEMIC_LOCK_VIOLATION",
            neg_lock_promoted,
        )
    )

    neg_extra_field = build_valid_record_fixture(scenario_id="ASFC-60")
    neg_extra_field["unexpected_extra_field"] = True
    cases.append(
        (
            "negative_additional_property",
            "record",
            False,
            "SCHEMA_VALIDATION_FAILED",
            neg_extra_field,
        )
    )

    neg_ucf_missing = build_valid_record_fixture(scenario_id="ASFC-59")
    del neg_ucf_missing["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"]
    cases.append(
        (
            "negative_ucf_boundary_missing",
            "record",
            False,
            "UCF_BOUNDARY_REFS_MISMATCH",
            neg_ucf_missing,
        )
    )

    neg_ucf_mutable = build_valid_record_fixture(scenario_id="ASFC-59")
    neg_ucf_mutable["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "relation"
    ] = "MUTABLE_REFERENCE"
    cases.append(
        (
            "negative_ucf_boundary_mutable_relation",
            "record",
            False,
            "UCF_BOUNDARY_REF_INVALID",
            neg_ucf_mutable,
        )
    )

    neg_ucf_missing_i32 = build_valid_record_fixture(scenario_id="ASFC-59")
    neg_ucf_missing_i32["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "aligned_invariants"
    ] = ["UCF-I31"]
    cases.append(
        (
            "negative_ucf_boundary_missing_ucf_i32",
            "record",
            False,
            "UCF_BOUNDARY_INVARIANTS_MISMATCH",
            neg_ucf_missing_i32,
        )
    )

    neg_ucf_forged_id = build_valid_record_fixture(scenario_id="ASFC-59")
    neg_ucf_forged_id["ra_01_2_traceability_matrix"]["ucf_boundary_contracts_readonly"][0][
        "schema_id"
    ] = "https://example.invalid/AOS-INTENT-001.schema.json"
    cases.append(
        (
            "negative_ucf_boundary_forged_schema_id",
            "record",
            False,
            "UCF_BOUNDARY_REF_INVALID",
            neg_ucf_forged_id,
        )
    )

    # Casos negativos de mutação de schema (5)
    mutated_open_schema = copy.deepcopy(schema)
    mutated_open_schema["additionalProperties"] = True
    cases.append(
        ("negative_schema_open_root", "schema", False, "SCHEMA_OPEN_OBJECT", mutated_open_schema)
    )

    mutated_lock_schema = copy.deepcopy(schema)
    mutated_lock_schema["x-arkhe-contract"]["epistemic_locks"]["FREEZE"] = "AUTHORIZED"
    cases.append(
        (
            "negative_schema_promoted_lock",
            "schema",
            False,
            "EPISTEMIC_LOCK_VIOLATION",
            mutated_lock_schema,
        )
    )

    mutated_missing_ucf_schema = copy.deepcopy(schema)
    del mutated_missing_ucf_schema["x-arkhe-contract"]["ra_01_2_traceability_matrix"][
        "ucf_boundary_contracts_readonly"
    ]
    cases.append(
        (
            "negative_schema_missing_ucf_boundary",
            "schema",
            False,
            "UCF_BOUNDARY_REFS_MISMATCH",
            mutated_missing_ucf_schema,
        )
    )

    mutated_ucf_invariants_schema = copy.deepcopy(schema)
    mutated_ucf_invariants_schema["x-arkhe-contract"]["ra_01_2_traceability_matrix"][
        "ucf_boundary_contracts_readonly"
    ][0]["aligned_invariants"] = ["UCF-I31"]
    cases.append(
        (
            "negative_schema_tampered_ucf_invariants",
            "schema",
            False,
            "UCF_BOUNDARY_INVARIANTS_MISMATCH",
            mutated_ucf_invariants_schema,
        )
    )

    mutated_optional_ucf_schema = copy.deepcopy(schema)
    mutated_optional_ucf_schema["$defs"]["Ra012TraceabilityMatrix"]["required"] = [
        req
        for req in mutated_optional_ucf_schema["$defs"]["Ra012TraceabilityMatrix"]["required"]
        if req != "ucf_boundary_contracts_readonly"
    ]
    cases.append(
        (
            "negative_schema_optional_ucf_boundary_ref",
            "schema",
            False,
            "UCF_BOUNDARY_REQUIRED_MISSING",
            mutated_optional_ucf_schema,
        )
    )

    violations: list[GateViolation] = []
    case_results: list[dict[str, Any]] = []
    passed_cases = 0

    for case_id, kind, expected_valid, expected_code, payload in cases:
        if kind == "record":
            case_violations, _ = verify_record_object(schema, payload)
        else:
            case_violations, _ = verify_schema_object(payload, repo_root=None)

        actual_valid = len(case_violations) == 0
        codes = sorted({item.code for item in case_violations})
        ok = actual_valid == expected_valid and (expected_code is None or expected_code in codes)
        if ok:
            passed_cases += 1
        else:
            violations.append(
                GateViolation(
                    "SELF_TEST_CASE_FAILED",
                    f"caso {case_id} falhou: expected_valid={expected_valid}, "
                    f"actual_valid={actual_valid}, expected_code={expected_code!r}, codes={codes!r}",
                )
            )
        case_results.append(
            {
                "actual_valid": actual_valid,
                "case_id": case_id,
                "expected_code": expected_code,
                "expected_valid": expected_valid,
                "observed_codes": codes,
                "passed": ok,
            }
        )

    summary = {
        "cases": case_results,
        "failed_cases": len(cases) - passed_cases,
        "passed_cases": passed_cases,
        "total_cases": len(cases),
    }
    return violations, summary


def evaluate_cli(
    *,
    mode: str,
    repo_root: Path,
    schema_path: Path,
    record_path: Path | None = None,
) -> AsfcVerificationReport:
    """Executa o modo solicitado (`check-schema`, `record` ou `self-test`) em modo fail-closed."""
    rel_schema = (
        schema_path.relative_to(repo_root).as_posix()
        if schema_path.is_relative_to(repo_root)
        else schema_path.as_posix()
    )
    try:
        schema, _, schema_sha256 = load_strict_json_file(schema_path)
    except AsfcContractError as exc:
        return AsfcVerificationReport(
            mode=mode,
            passed=False,
            status="FAIL_CLOSED",
            schema_path=rel_schema,
            schema_sha256="",
            violations=(GateViolation(exc.code, str(exc)),),
        )

    schema_violations, schema_summary = verify_schema_object(schema, repo_root=repo_root)
    all_violations = list(schema_violations)
    record_summary: dict[str, Any] | None = None
    self_test_summary: dict[str, Any] | None = None

    if mode == "record":
        if record_path is None:
            all_violations.append(
                GateViolation("MISSING_RECORD_PATH", "--record exige um caminho de arquivo JSON")
            )
        else:
            try:
                record, _, _ = load_strict_json_file(record_path)
            except AsfcContractError as exc:
                all_violations.append(GateViolation(exc.code, str(exc)))
            else:
                rec_violations, record_summary = verify_record_object(schema, record)
                all_violations.extend(rec_violations)
    elif mode == "self-test":
        st_violations, self_test_summary = run_self_test(schema)
        all_violations.extend(st_violations)

    passed = len(all_violations) == 0
    return AsfcVerificationReport(
        mode=mode,
        passed=passed,
        status="PASS" if passed else "FAIL_CLOSED",
        schema_path=rel_schema,
        schema_sha256=schema_sha256,
        violations=tuple(all_violations),
        schema_summary=schema_summary,
        record_summary=record_summary,
        self_test_summary=self_test_summary,
    )


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Verificador CLI offline fail-closed para "
            "ARKHE-AUTHORITY-SERIALIZATION-AND-FENCING-CONTRACT-v0.1."
        )
    )
    parser.add_argument(
        "--repo-root",
        type=Path,
        default=REPO_ROOT_DEFAULT,
        help="Raiz do repositório Arkhe-OS.",
    )
    parser.add_argument(
        "--schema",
        type=Path,
        default=None,
        help="Caminho alternativo para o schema ASFC v0.1.",
    )
    mode_group = parser.add_mutually_exclusive_group(required=True)
    mode_group.add_argument(
        "--check-schema",
        action="store_true",
        help="Valida fechamento Draft 2020-12 e metadados normativos do schema ASFC v0.1.",
    )
    mode_group.add_argument(
        "--record",
        type=Path,
        default=None,
        help="Valida um registro JSON arkhe.aos.asfc.v0.1 contra o contrato ASFC v0.1.",
    )
    mode_group.add_argument(
        "--self-test",
        action="store_true",
        help="Executa --check-schema e bateria determinística em memória.",
    )
    parser.add_argument(
        "--json",
        action="store_true",
        help="Emite relatório JSON determinístico (sort_keys=True).",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    repo_root = args.repo_root.resolve()
    schema_path = (
        args.schema.resolve() if args.schema is not None else (repo_root / DEFAULT_SCHEMA_REL)
    )

    if args.check_schema:
        mode = "check-schema"
        record_path = None
    elif args.self_test:
        mode = "self-test"
        record_path = None
    else:
        mode = "record"
        record_path = args.record.resolve()

    report = evaluate_cli(
        mode=mode,
        repo_root=repo_root,
        schema_path=schema_path,
        record_path=record_path,
    )
    if args.json:
        print(json.dumps(report.to_dict(), indent=2, sort_keys=True, ensure_ascii=False))
    else:
        print(f"[{report.status}] mode={report.mode} schema={report.schema_path}")
        for violation in report.violations:
            print(f"  - {violation.code}: {violation.message}")
    return 0 if report.passed else 1


if __name__ == "__main__":
    raise SystemExit(main())
