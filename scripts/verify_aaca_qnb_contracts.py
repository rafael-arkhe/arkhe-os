#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-contracts`: valida o contrato fechado
   `docs/contracts/AACA-QNB-EVIDENCE-001.schema.json`, sua dependência somente-leitura
   `docs/contracts/AOS-PROVENANCE-001.schema.json` e a matriz experimental normativa
   `docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`:
   - conformidade JSON Schema Draft 2020-12 (`Draft202012Validator.check_schema`);
   - fechamento recursivo de objetos estruturais (`additionalProperties: false`);
   - separação dos 3 eixos independentes (`E1`: `phenomenon_status`,
     `E2`: `mechanism_status`, `E3`: `cognitive_function_status`);
   - declaração completa dos 8 invariantes `QNB-I01..QNB-I08`, travas epistêmicas
     fail-closed, fronteiras de não-duplicação (`5AbRU8ztsm4`, `KznDTqcAhNc`,
     `DSqVlhPf-uU`) e composição por `$ref` imutável para
     `AOS-PROVENANCE-001.schema.json`;
   - invariantes estruturais da matriz experimental (`normative_state`,
     `epistemic_locks`, 8 subdomínios `QNB-01..QNB-08`, 5 protocolos
     `QNB-EXP-01..05`, 8 experimentos `QNB-BENCH-01..08`), aderência cruzada
     não-vacuosa com `AACA-QNB-EVIDENCE-001.schema.json` (enums `E1`/`E2`/`E3` e
     `subdomain_id`) e digest canônico RFC 8785 JCS SHA-256 (`matrix_jcs_sha256`).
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
   (BOM, chaves duplicadas, `NaN`/`Infinity`), mutações de schema e mutações da matriz
   experimental e de aderência cruzada.
4. `--json`: emite relatório JSON determinístico (`sort_keys=True`).
"""

from __future__ import annotations

import argparse
import copy
import hashlib
import json
import math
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
MATRIX_REL = Path("docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json")

EXPECTED_MATRIX_CONTRACT_ID = "AACA-QNB-EXPERIMENT-MATRIX-v0.1"
EXPECTED_MATRIX_SCHEMA_VERSION = "arkhe.aaca.qnb_experiment_matrix.v0.1"
EXPECTED_MATRIX_STATUS = "NORMATIVE_CLOSED_MATRIX"
EXPECTED_MATRIX_DOMAIN_PROFILE = "D02"
EXPECTED_MATRIX_NORMATIVE_STATE: dict[str, str] = {
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "SPECIFICATION": "NOT_FROZEN",
}
EXPECTED_MATRIX_EPISTEMIC_LOCKS: dict[str, str] = {
    "EXPERIMENTAL_PROTOCOLS": "NOT_ESTABLISHED",
    "INDEPENDENT_REPLICATION": "NOT_ESTABLISHED",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
EXPECTED_MATRIX_FALSE_LOCKS: tuple[str, ...] = (
    "authority_eligible",
    "simulation_equals_hardware",
    "implicit_promotion_allowed",
    "classical_null_model_bypass_allowed",
    "coherence_implies_entanglement",
    "classical_correlation_implies_entanglement",
    "classical_correlation_equals_entanglement",
    "single_lab_claim_sufficient",
    "single_lab_replication_allowed",
    "agi_mandatory_dependency_allowed",
)
EXPECTED_MATRIX_FORBIDDEN_PROMOTION_FLAGS: tuple[str, ...] = (
    "compiled_in_reality_ir",
    "authority_eligible",
    "entanglement_established",
    "production_promoted",
)
EXPECTED_MATRIX_INITIAL_LEVELS: dict[str, str] = {
    "E1": "NOT_TESTED",
    "E2": "NOT_PROPOSED",
    "E3": "NOT_PROPOSED",
}
EXPECTED_MATRIX_SUBDOMAIN_NAMES: dict[str, str] = {
    "QNB-01": "Myelin Electrodynamics",
    "QNB-02": "Microtubule Biophysics",
    "QNB-03": "Quantum Photonics",
    "QNB-04": "Radical Pair Dynamics",
    "QNB-05": "Quantum Coherence",
    "QNB-06": "Molecular Resonance",
    "QNB-07": "Neuronal Information Transfer",
    "QNB-08": "Cognitive Causality",
}
EXPECTED_MATRIX_PROTOCOL_IDS: tuple[str, ...] = tuple(f"QNB-EXP-{i:02d}" for i in range(1, 6))
EXPECTED_MATRIX_PROTOCOL_KEYS: dict[str, str] = {
    "QNB-EXP-01": "myelin_photonic_cavity",
    "QNB-EXP-02": "myelin_photon_entanglement",
    "QNB-EXP-03": "microtubule_oscillations",
    "QNB-EXP-04": "tubulin_entanglement",
    "QNB-EXP-05": "memory_cognitive_integration",
}
EXPECTED_MATRIX_EXPERIMENT_IDS: tuple[str, ...] = tuple(f"QNB-BENCH-{i:02d}" for i in range(1, 9))
EXPECTED_MATRIX_REQUIRED_PROTOCOL_INVARIANTS: tuple[str, ...] = (
    "QNB-I03",
    "QNB-I04",
    "QNB-I05",
    "QNB-I06",
    "QNB-I07",
)
JCS_SAFE_INT_MAX = (1 << 53) - 1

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


def _utf16_code_unit_key(text: str) -> tuple[int, ...]:
    """Chave de ordenação RFC 8785 §3.2.3 por unidades UTF-16 unsigned (big-endian)."""
    raw = text.encode("utf-16-be")
    return tuple(int.from_bytes(raw[i : i + 2], "big") for i in range(0, len(raw), 2))


def _serialize_jcs_string(value: str) -> str:
    """Serializa uma string JSON conforme RFC 8785 §3.2.2.2."""
    out = ['"']
    for ch in value:
        code = ord(ch)
        if ch == '"':
            out.append('\\"')
        elif ch == "\\":
            out.append("\\\\")
        elif code == 0x08:
            out.append("\\b")
        elif code == 0x09:
            out.append("\\t")
        elif code == 0x0A:
            out.append("\\n")
        elif code == 0x0C:
            out.append("\\f")
        elif code == 0x0D:
            out.append("\\r")
        elif code < 0x20:
            out.append(f"\\u{code:04x}")
        else:
            out.append(ch)
    out.append('"')
    return "".join(out)


def _serialize_jcs_number(value: int | float) -> str:
    """Serializa número JSON conforme RFC 8785 §3.2.2.3 (ECMA-262 Number::toString)."""
    if isinstance(value, int) and not isinstance(value, bool):
        if -JCS_SAFE_INT_MAX <= value <= JCS_SAFE_INT_MAX:
            return str(value)
        num = float(value)
    elif isinstance(value, float):
        num = value
    else:
        raise AacaQnbVerifierError(
            "JCS_INVALID_NUMBER",
            f"tipo numérico inválido para serialização JCS: {type(value).__name__}",
        )

    if not math.isfinite(num):
        raise AacaQnbVerifierError(
            "JSON_NON_FINITE",
            f"número não finito proibido em RFC 8785 JCS: {num!r}",
        )
    if num == 0.0:
        return "0"

    sign = "-" if num < 0.0 else ""
    abs_num = abs(num)
    raw = repr(abs_num)

    if "e" in raw or "E" in raw:
        mantissa, exp_part = raw.lower().split("e", 1)
        exp_val = int(exp_part)
    else:
        mantissa = raw
        exp_val = 0

    if "." in mantissa:
        int_part, frac_part = mantissa.split(".", 1)
    else:
        int_part, frac_part = mantissa, ""

    raw_digits = int_part + frac_part
    first_non_zero = 0
    while first_non_zero < len(raw_digits) and raw_digits[first_non_zero] == "0":
        first_non_zero += 1
    digits = raw_digits[first_non_zero:].rstrip("0")
    if not digits:
        return "0"

    # n satisfaz 10^(n-1) <= abs_num < 10^n (ECMA-262 §7.1.12.1)
    n = len(int_part) - first_non_zero + exp_val
    k = len(digits)

    if k <= n <= 21:
        return f"{sign}{digits}{'0' * (n - k)}"
    if 0 < n <= 21:
        return f"{sign}{digits[:n]}.{digits[n:]}"
    if -6 < n <= 0:
        return f"{sign}0.{'0' * (-n)}{digits}"

    sci_exp = n - 1
    sci_exp_str = f"+{sci_exp}" if sci_exp > 0 else str(sci_exp)
    if k == 1:
        return f"{sign}{digits}e{sci_exp_str}"
    return f"{sign}{digits[0]}.{digits[1:]}e{sci_exp_str}"


def serialize_jcs(value: Any) -> str:
    """Serializa valor JSON arbitrário conforme RFC 8785 (JSON Canonicalization Scheme)."""
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, (int, float)):
        return _serialize_jcs_number(value)
    if isinstance(value, str):
        return _serialize_jcs_string(value)
    if isinstance(value, list):
        return "[" + ",".join(serialize_jcs(item) for item in value) + "]"
    if isinstance(value, dict):
        sorted_keys = sorted(value.keys(), key=_utf16_code_unit_key)
        parts = [f"{_serialize_jcs_string(k)}:{serialize_jcs(value[k])}" for k in sorted_keys]
        return "{" + ",".join(parts) + "}"
    raise AacaQnbVerifierError(
        "JCS_UNSUPPORTED_TYPE",
        f"tipo não suportado na serialização RFC 8785 JCS: {type(value).__name__}",
    )


def compute_jcs_sha256(value: Any) -> str:
    """Calcula digest `sha256:<hex>` sobre a serialização canônica RFC 8785 JCS."""
    canonical_bytes = serialize_jcs(value).encode("utf-8")
    return f"sha256:{hashlib.sha256(canonical_bytes).hexdigest()}"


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


def _is_strict_int(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool)


def _is_finite_number(value: Any) -> bool:
    return not isinstance(value, bool) and isinstance(value, (int, float)) and math.isfinite(value)


def _is_non_empty_str_list(value: Any) -> bool:
    return (
        isinstance(value, list)
        and len(value) > 0
        and all(isinstance(item, str) and bool(item.strip()) for item in value)
    )


def _extract_schema_property_enums(
    node: Any,
    key_name: str,
    found: list[list[Any]],
) -> None:
    """Coleta listas `enum` sob `key_name` ignorando blocos condicionais e metadados."""
    if isinstance(node, dict):
        prop = node.get(key_name)
        if isinstance(prop, dict) and isinstance(prop.get("enum"), list):
            found.append(prop["enum"])
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _extract_schema_property_enums(value, key_name, found)
    elif isinstance(node, list):
        for item in node:
            _extract_schema_property_enums(item, key_name, found)


def validate_experiment_matrix(
    matrix: dict[str, Any],
    evidence_schema: dict[str, Any],
    provenance_schema: dict[str, Any],
) -> list[Violation]:
    """Valida invariantes estruturais de AACA-QNB-EXPERIMENT-MATRIX-v0.1 e aderência cruzada."""
    violations: list[Violation] = []

    if matrix.get("contract_id") != EXPECTED_MATRIX_CONTRACT_ID:
        violations.append(
            Violation(
                "QNB_MATRIX_CONTRACT_ID_MISMATCH",
                f"matrix.contract_id esperado {EXPECTED_MATRIX_CONTRACT_ID!r}, "
                f"obtido {matrix.get('contract_id')!r}",
            )
        )
    if matrix.get("schema_version") != EXPECTED_MATRIX_SCHEMA_VERSION:
        violations.append(
            Violation(
                "QNB_MATRIX_SCHEMA_VERSION_MISMATCH",
                f"matrix.schema_version esperado {EXPECTED_MATRIX_SCHEMA_VERSION!r}, "
                f"obtido {matrix.get('schema_version')!r}",
            )
        )
    if matrix.get("status") != EXPECTED_MATRIX_STATUS:
        violations.append(
            Violation(
                "QNB_MATRIX_STATUS_MISMATCH",
                f"matrix.status esperado {EXPECTED_MATRIX_STATUS!r}, "
                f"obtido {matrix.get('status')!r}",
            )
        )
    if matrix.get("domain_profile_ref") != EXPECTED_MATRIX_DOMAIN_PROFILE:
        violations.append(
            Violation(
                "QNB_MATRIX_DOMAIN_PROFILE_MISMATCH",
                f"matrix.domain_profile_ref esperado {EXPECTED_MATRIX_DOMAIN_PROFILE!r}, "
                f"obtido {matrix.get('domain_profile_ref')!r}",
            )
        )
    if matrix.get("parent_evidence_contract_id") != CONTRACT_ID:
        violations.append(
            Violation(
                "QNB_MATRIX_PARENT_CONTRACT_MISMATCH",
                f"matrix.parent_evidence_contract_id esperado {CONTRACT_ID!r}, "
                f"obtido {matrix.get('parent_evidence_contract_id')!r}",
            )
        )
    if matrix.get("parent_evidence_schema_rel_path") != EVIDENCE_SCHEMA_REL.as_posix():
        violations.append(
            Violation(
                "QNB_MATRIX_PARENT_PATH_MISMATCH",
                f"matrix.parent_evidence_schema_rel_path esperado "
                f"{EVIDENCE_SCHEMA_REL.as_posix()!r}, "
                f"obtido {matrix.get('parent_evidence_schema_rel_path')!r}",
            )
        )

    # 1. Travas normativas na raiz
    normative_state = matrix.get("normative_state")
    if not isinstance(normative_state, dict):
        violations.append(
            Violation(
                "QNB_MATRIX_NORMATIVE_STATE_INVALID",
                "matrix.normative_state ausente ou não é um objeto JSON",
            )
        )
    else:
        for key, expected_val in EXPECTED_MATRIX_NORMATIVE_STATE.items():
            if normative_state.get(key) != expected_val:
                violations.append(
                    Violation(
                        "QNB_MATRIX_NORMATIVE_STATE_DRIFT",
                        f"matrix.normative_state.{key} esperado {expected_val!r}, "
                        f"obtido {normative_state.get(key)!r}",
                    )
                )

    # 2. Travas epistêmicas na raiz
    epistemic_locks = matrix.get("epistemic_locks")
    if not isinstance(epistemic_locks, dict):
        violations.append(
            Violation(
                "QNB_MATRIX_EPISTEMIC_LOCKS_INVALID",
                "matrix.epistemic_locks ausente ou não é um objeto JSON",
            )
        )
    else:
        for lock_key, expected_val in EXPECTED_MATRIX_EPISTEMIC_LOCKS.items():
            if epistemic_locks.get(lock_key) != expected_val:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EPISTEMIC_LOCK_DRIFT",
                        f"matrix.epistemic_locks.{lock_key} esperado {expected_val!r}, "
                        f"obtido {epistemic_locks.get(lock_key)!r}",
                    )
                )
        for count_key, expected_count in (
            ("closed_subdomain_count", len(EXPECTED_SUBDOMAIN_IDS)),
            ("closed_protocol_count", len(EXPECTED_MATRIX_PROTOCOL_IDS)),
            ("closed_experiment_count", len(EXPECTED_MATRIX_EXPERIMENT_IDS)),
        ):
            val = epistemic_locks.get(count_key)
            if not _is_strict_int(val) or val != expected_count:
                violations.append(
                    Violation(
                        "QNB_MATRIX_CLOSED_COUNT_DRIFT",
                        f"matrix.epistemic_locks.{count_key} esperado {expected_count}, "
                        f"obtido {val!r}",
                    )
                )
        min_labs = epistemic_locks.get("multi_lab_replication_min_labs")
        if not _is_strict_int(min_labs) or min_labs < 2:
            violations.append(
                Violation(
                    "QNB_MATRIX_MULTI_LAB_FLOOR_DRIFT",
                    f"matrix.epistemic_locks.multi_lab_replication_min_labs deve ser inteiro >= 2, "
                    f"obtido {min_labs!r}",
                )
            )
        for false_lock in EXPECTED_MATRIX_FALSE_LOCKS:
            if epistemic_locks.get(false_lock) is not False:
                violations.append(
                    Violation(
                        "QNB_MATRIX_FALSE_LOCK_VIOLATION",
                        f"matrix.epistemic_locks.{false_lock} deve ser false, "
                        f"obtido {epistemic_locks.get(false_lock)!r}",
                    )
                )
        forbidden_flags = epistemic_locks.get("forbidden_promotion_flags")
        if not isinstance(forbidden_flags, list) or set(forbidden_flags) != set(
            EXPECTED_MATRIX_FORBIDDEN_PROMOTION_FLAGS
        ):
            violations.append(
                Violation(
                    "QNB_MATRIX_FORBIDDEN_FLAGS_DRIFT",
                    "matrix.epistemic_locks.forbidden_promotion_flags divergente do conjunto fechado",
                )
            )

    # 3. Aderência cruzada não-vacuosa com AACA-QNB-EVIDENCE-001.schema.json e AOS-PROVENANCE-001
    refs = matrix.get("immutable_contract_refs")
    if not isinstance(refs, dict):
        violations.append(
            Violation(
                "QNB_MATRIX_IMMUTABLE_REFS_INVALID",
                "matrix.immutable_contract_refs ausente ou inválido",
            )
        )
    else:
        ev_ref = refs.get("aaca_qnb_evidence_contract_id")
        prov_ref = refs.get("provenance_contract_id")
        if ev_ref != EXPECTED_EVIDENCE_SCHEMA_ID or evidence_schema.get("$id") != ev_ref:
            violations.append(
                Violation(
                    "QNB_MATRIX_CROSS_EVIDENCE_ID_MISMATCH",
                    f"aderência cruzada violada: immutable_contract_refs.aaca_qnb_evidence_contract_id "
                    f"({ev_ref!r}) diverge de AACA-QNB-EVIDENCE-001.$id ({evidence_schema.get('$id')!r})",
                )
            )
        if prov_ref != EXPECTED_PROVENANCE_SCHEMA_ID or provenance_schema.get("$id") != prov_ref:
            violations.append(
                Violation(
                    "QNB_MATRIX_CROSS_PROVENANCE_ID_MISMATCH",
                    f"aderência cruzada violada: immutable_contract_refs.provenance_contract_id "
                    f"({prov_ref!r}) diverge de AOS-PROVENANCE-001.$id ({provenance_schema.get('$id')!r})",
                )
            )

    evidence_props = evidence_schema.get("properties")
    evidence_required = evidence_schema.get("required")
    schema_subdomain_enum: set[str] = set()
    schema_axis_enums: dict[str, tuple[str, ...]] = {}
    expected_axis_enums: dict[str, tuple[str, ...]] = {
        "E1": EXPECTED_PHENOMENON_STATUSES,
        "E2": EXPECTED_MECHANISM_STATUSES,
        "E3": EXPECTED_COGNITIVE_FUNCTION_STATUSES,
    }

    if not isinstance(evidence_props, dict) or not isinstance(evidence_required, list):
        violations.append(
            Violation(
                "QNB_MATRIX_CROSS_SCHEMA_STRUCTURE_INVALID",
                "aderência cruzada violada: properties/required ausentes em AACA-QNB-EVIDENCE-001",
            )
        )
    else:
        for req_prop in (
            "subdomain_id",
            "phenomenon_status",
            "mechanism_status",
            "cognitive_function_status",
        ):
            if req_prop not in evidence_required:
                violations.append(
                    Violation(
                        "QNB_MATRIX_CROSS_REQUIRED_MISSING",
                        f"aderência cruzada violada: {req_prop!r} ausente em required do schema de evidência",
                    )
                )

        subdomain_enums: list[list[Any]] = []
        _extract_schema_property_enums(evidence_props, "subdomain_id", subdomain_enums)
        if not subdomain_enums:
            violations.append(
                Violation(
                    "QNB_MATRIX_CROSS_VACUOUS_SUBDOMAIN_ENUM",
                    "aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
                    "subdomain_id em AACA-QNB-EVIDENCE-001.schema.json",
                )
            )
        else:
            for enum_vals in subdomain_enums:
                if tuple(enum_vals) != EXPECTED_SUBDOMAIN_IDS:
                    violations.append(
                        Violation(
                            "QNB_MATRIX_CROSS_SUBDOMAIN_ENUM_DRIFT",
                            f"aderência cruzada violada: enum de subdomain_id ({enum_vals!r}) "
                            f"diverge de {list(EXPECTED_SUBDOMAIN_IDS)}",
                        )
                    )
            schema_subdomain_enum = {str(item) for item in subdomain_enums[0]}

        baseline_policy = matrix.get("evidence_tier_baseline_policy")
        initial_levels = (
            baseline_policy.get("initial_levels") if isinstance(baseline_policy, dict) else None
        )
        if (
            not isinstance(baseline_policy, dict)
            or baseline_policy.get("implicit_promotion_allowed") is not False
        ):
            violations.append(
                Violation(
                    "QNB_MATRIX_BASELINE_POLICY_INVALID",
                    "matrix.evidence_tier_baseline_policy.implicit_promotion_allowed deve ser false",
                )
            )
        if initial_levels != EXPECTED_MATRIX_INITIAL_LEVELS:
            violations.append(
                Violation(
                    "QNB_MATRIX_INITIAL_LEVELS_DRIFT",
                    f"matrix.evidence_tier_baseline_policy.initial_levels esperado "
                    f"{EXPECTED_MATRIX_INITIAL_LEVELS!r}, obtido {initial_levels!r}",
                )
            )

        for axis_key, prop_name in EXPECTED_AXES.items():
            axis_enums: list[list[Any]] = []
            _extract_schema_property_enums(evidence_props, prop_name, axis_enums)
            if not axis_enums:
                violations.append(
                    Violation(
                        "QNB_MATRIX_CROSS_VACUOUS_AXIS_ENUM",
                        f"aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
                        f"{prop_name!r} ({axis_key}) em AACA-QNB-EVIDENCE-001.schema.json",
                    )
                )
                continue
            for enum_vals in axis_enums:
                if tuple(enum_vals) != expected_axis_enums[axis_key]:
                    violations.append(
                        Violation(
                            "QNB_MATRIX_CROSS_AXIS_ENUM_DRIFT",
                            f"aderência cruzada violada: enum de {prop_name!r} ({axis_key}) "
                            f"diverge do canônico {list(expected_axis_enums[axis_key])}",
                        )
                    )
                if isinstance(initial_levels, dict):
                    init_val = initial_levels.get(axis_key)
                    if init_val not in enum_vals:
                        violations.append(
                            Violation(
                                "QNB_MATRIX_CROSS_INITIAL_LEVEL_UNDECLARED",
                                f"aderência cruzada violada: nível inicial {init_val!r} de "
                                f"{axis_key} ausente no enum de {prop_name!r}",
                            )
                        )
            schema_axis_enums[axis_key] = tuple(str(item) for item in axis_enums[0])

    # 4. 8 subdomínios fechados (QNB-01..QNB-08)
    subdomains = matrix.get("subdomains")
    if not isinstance(subdomains, list) or len(subdomains) != len(EXPECTED_SUBDOMAIN_IDS):
        violations.append(
            Violation(
                "QNB_MATRIX_SUBDOMAINS_COUNT_INVALID",
                f"matrix.subdomains deve conter exatamente {len(EXPECTED_SUBDOMAIN_IDS)} "
                f"subdomínios QNB-01..QNB-08",
            )
        )
    else:
        seen_subdomains: list[str] = []
        for idx, sub in enumerate(subdomains):
            if not isinstance(sub, dict):
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_INVALID",
                        f"matrix.subdomains[{idx}] deve ser um objeto JSON",
                    )
                )
                continue
            sub_id = sub.get("subdomain_id")
            if not isinstance(sub_id, str) or sub_id not in EXPECTED_MATRIX_SUBDOMAIN_NAMES:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_ID_INVALID",
                        f"matrix.subdomains[{idx}].subdomain_id inválido: {sub_id!r}",
                    )
                )
                continue
            if sub_id in seen_subdomains:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_DUPLICATE",
                        f"matrix.subdomains contém subdomain_id duplicado: {sub_id!r}",
                    )
                )
            seen_subdomains.append(sub_id)
            if schema_subdomain_enum and sub_id not in schema_subdomain_enum:
                violations.append(
                    Violation(
                        "QNB_MATRIX_CROSS_SUBDOMAIN_UNDECLARED",
                        f"subdomínio {sub_id!r} ausente no enum subdomain_id de AACA-QNB-EVIDENCE-001",
                    )
                )
            if sub.get("name") != EXPECTED_MATRIX_SUBDOMAIN_NAMES[sub_id]:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_NAME_DRIFT",
                        f"matrix.subdomains[{sub_id}].name esperado "
                        f"{EXPECTED_MATRIX_SUBDOMAIN_NAMES[sub_id]!r}, obtido {sub.get('name')!r}",
                    )
                )
            levels = sub.get("evidence_levels")
            if levels != EXPECTED_MATRIX_INITIAL_LEVELS:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_LEVELS_DRIFT",
                        f"matrix.subdomains[{sub_id}].evidence_levels deve permanecer em "
                        f"{EXPECTED_MATRIX_INITIAL_LEVELS!r}, obtido {levels!r}",
                    )
                )
            elif schema_axis_enums:
                for axis_key, level_val in levels.items():
                    if level_val not in schema_axis_enums.get(axis_key, ()):
                        violations.append(
                            Violation(
                                "QNB_MATRIX_CROSS_SUBDOMAIN_LEVEL_UNDECLARED",
                                f"matrix.subdomains[{sub_id}].evidence_levels.{axis_key}={level_val!r} "
                                "ausente no schema de evidência",
                            )
                        )
            if sub.get("implicit_promotion_allowed") is not False:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_PROMOTION_UNLOCKED",
                        f"matrix.subdomains[{sub_id}].implicit_promotion_allowed deve ser false",
                    )
                )
            if sub.get("promotion_blocked") is not True:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_PROMOTION_UNBLOCKED",
                        f"matrix.subdomains[{sub_id}].promotion_blocked deve ser true",
                    )
                )
            if sub.get("authority_eligible") is not False:
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_AUTHORITY_UNLOCKED",
                        f"matrix.subdomains[{sub_id}].authority_eligible deve ser false",
                    )
                )
            covered_by = sub.get("covered_by_protocols")
            if not _is_non_empty_str_list(covered_by) or not set(covered_by).issubset(
                set(EXPECTED_MATRIX_PROTOCOL_IDS)
            ):
                violations.append(
                    Violation(
                        "QNB_MATRIX_SUBDOMAIN_PROTOCOLS_INVALID",
                        f"matrix.subdomains[{sub_id}].covered_by_protocols inválido: {covered_by!r}",
                    )
                )
        if tuple(seen_subdomains) != EXPECTED_SUBDOMAIN_IDS:
            violations.append(
                Violation(
                    "QNB_MATRIX_SUBDOMAINS_SET_DRIFT",
                    f"matrix.subdomains deve listar exatamente {list(EXPECTED_SUBDOMAIN_IDS)}, "
                    f"obtido {seen_subdomains!r}",
                )
            )

    # 5. 5 protocolos experimentais obrigatórios (QNB-EXP-01..QNB-EXP-05)
    protocols = matrix.get("experimental_protocols")
    if not isinstance(protocols, list) or len(protocols) != len(EXPECTED_MATRIX_PROTOCOL_IDS):
        violations.append(
            Violation(
                "QNB_MATRIX_PROTOCOLS_COUNT_INVALID",
                f"matrix.experimental_protocols deve conter exatamente "
                f"{len(EXPECTED_MATRIX_PROTOCOL_IDS)} protocolos QNB-EXP-01..QNB-EXP-05",
            )
        )
    else:
        seen_protocols: list[str] = []
        covered_subdomains: set[str] = set()
        for idx, proto in enumerate(protocols):
            if not isinstance(proto, dict):
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_INVALID",
                        f"matrix.experimental_protocols[{idx}] deve ser um objeto JSON",
                    )
                )
                continue
            proto_id = proto.get("protocol_id")
            if not isinstance(proto_id, str) or proto_id not in EXPECTED_MATRIX_PROTOCOL_KEYS:
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_ID_INVALID",
                        f"matrix.experimental_protocols[{idx}].protocol_id inválido: {proto_id!r}",
                    )
                )
                continue
            if proto_id in seen_protocols:
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_DUPLICATE",
                        f"matrix.experimental_protocols contém protocol_id duplicado: {proto_id!r}",
                    )
                )
            seen_protocols.append(proto_id)
            if proto.get("protocol_key") != EXPECTED_MATRIX_PROTOCOL_KEYS[proto_id]:
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_KEY_DRIFT",
                        f"matrix.experimental_protocols[{proto_id}].protocol_key esperado "
                        f"{EXPECTED_MATRIX_PROTOCOL_KEYS[proto_id]!r}, "
                        f"obtido {proto.get('protocol_key')!r}",
                    )
                )
            if proto.get("status") != "NOT_ESTABLISHED":
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_STATUS_DRIFT",
                        f"matrix.experimental_protocols[{proto_id}].status deve ser 'NOT_ESTABLISHED'",
                    )
                )
            targets = proto.get("target_subdomains")
            if not _is_non_empty_str_list(targets) or not set(targets).issubset(
                set(EXPECTED_SUBDOMAIN_IDS)
            ):
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_TARGETS_INVALID",
                        f"matrix.experimental_protocols[{proto_id}].target_subdomains inválido",
                    )
                )
            else:
                covered_subdomains.update(targets)

            for list_field in (
                "classical_null_models_required",
                "forbidden_conflations",
                "physiological_controls",
                "causal_identification_requirements",
            ):
                if not _is_non_empty_str_list(proto.get(list_field)):
                    violations.append(
                        Violation(
                            "QNB_MATRIX_PROTOCOL_BLOCK_EMPTY",
                            f"matrix.experimental_protocols[{proto_id}].{list_field} deve ser lista não vazia",
                        )
                    )
            proto_min_labs = proto.get("multi_lab_replication_min_labs")
            if not _is_strict_int(proto_min_labs) or proto_min_labs < 2:
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_MULTI_LAB_DRIFT",
                        f"matrix.experimental_protocols[{proto_id}].multi_lab_replication_min_labs "
                        f"deve ser inteiro >= 2, obtido {proto_min_labs!r}",
                    )
                )
            proto_locks = proto.get("epistemic_locks")
            if not isinstance(proto_locks, dict):
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_LOCKS_INVALID",
                        f"matrix.experimental_protocols[{proto_id}].epistemic_locks ausente ou inválido",
                    )
                )
            else:
                for lock_key, expected_val in EXPECTED_MATRIX_EPISTEMIC_LOCKS.items():
                    if proto_locks.get(lock_key) != expected_val:
                        violations.append(
                            Violation(
                                "QNB_MATRIX_PROTOCOL_LOCK_DRIFT",
                                f"matrix.experimental_protocols[{proto_id}].epistemic_locks.{lock_key} "
                                f"esperado {expected_val!r}, obtido {proto_locks.get(lock_key)!r}",
                            )
                        )
            invs = proto.get("invariants_enforced")
            if not _is_non_empty_str_list(invs) or not set(
                EXPECTED_MATRIX_REQUIRED_PROTOCOL_INVARIANTS
            ).issubset(set(invs)):
                violations.append(
                    Violation(
                        "QNB_MATRIX_PROTOCOL_INVARIANTS_DRIFT",
                        f"matrix.experimental_protocols[{proto_id}].invariants_enforced incompleto",
                    )
                )
        if tuple(seen_protocols) != EXPECTED_MATRIX_PROTOCOL_IDS:
            violations.append(
                Violation(
                    "QNB_MATRIX_PROTOCOLS_SET_DRIFT",
                    f"matrix.experimental_protocols deve listar {list(EXPECTED_MATRIX_PROTOCOL_IDS)}, "
                    f"obtido {seen_protocols!r}",
                )
            )
        if covered_subdomains != set(EXPECTED_SUBDOMAIN_IDS):
            violations.append(
                Violation(
                    "QNB_MATRIX_PROTOCOLS_UNCOVERED_SUBDOMAINS",
                    f"subdomínios sem cobertura por protocolos: "
                    f"{sorted(set(EXPECTED_SUBDOMAIN_IDS) - covered_subdomains)}",
                )
            )

    # 6. 8 experimentos fechados (QNB-BENCH-01..QNB-BENCH-08)
    experiments = matrix.get("experiments")
    if not isinstance(experiments, list) or len(experiments) != len(EXPECTED_MATRIX_EXPERIMENT_IDS):
        violations.append(
            Violation(
                "QNB_MATRIX_EXPERIMENTS_COUNT_INVALID",
                f"matrix.experiments deve conter exatamente {len(EXPECTED_MATRIX_EXPERIMENT_IDS)} "
                f"experimentos QNB-BENCH-01..QNB-BENCH-08",
            )
        )
    else:
        seen_exp_ids: list[str] = []
        for idx, exp in enumerate(experiments):
            if not isinstance(exp, dict):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_INVALID",
                        f"matrix.experiments[{idx}] deve ser um objeto JSON",
                    )
                )
                continue
            exp_id = exp.get("experiment_id")
            if not isinstance(exp_id, str) or exp_id not in EXPECTED_MATRIX_EXPERIMENT_IDS:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_ID_INVALID",
                        f"matrix.experiments[{idx}].experiment_id inválido: {exp_id!r}",
                    )
                )
                continue
            if exp_id in seen_exp_ids:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_DUPLICATE",
                        f"matrix.experiments contém experiment_id duplicado: {exp_id!r}",
                    )
                )
            seen_exp_ids.append(exp_id)

            exp_sub = exp.get("subdomain_id")
            if not isinstance(exp_sub, str) or exp_sub not in EXPECTED_MATRIX_SUBDOMAIN_NAMES:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_SUBDOMAIN_INVALID",
                        f"matrix.experiments[{exp_id}].subdomain_id inválido: {exp_sub!r}",
                    )
                )
            elif schema_subdomain_enum and exp_sub not in schema_subdomain_enum:
                violations.append(
                    Violation(
                        "QNB_MATRIX_CROSS_EXPERIMENT_SUBDOMAIN_UNDECLARED",
                        f"matrix.experiments[{exp_id}].subdomain_id={exp_sub!r} ausente em "
                        "AACA-QNB-EVIDENCE-001.schema.json",
                    )
                )

            if exp.get("domain_profile_ref") != EXPECTED_MATRIX_DOMAIN_PROFILE:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_PROFILE_REF_DRIFT",
                        f"matrix.experiments[{exp_id}].domain_profile_ref deve ser 'D02'",
                    )
                )

            exp_locks = exp.get("epistemic_locks")
            if not isinstance(exp_locks, dict):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_LOCKS_INVALID",
                        f"matrix.experiments[{exp_id}].epistemic_locks ausente ou inválido",
                    )
                )
            else:
                for flag in EXPECTED_MATRIX_FORBIDDEN_PROMOTION_FLAGS:
                    if exp_locks.get(flag) is not False:
                        violations.append(
                            Violation(
                                "QNB_MATRIX_EXPERIMENT_PROMOTION_FLAG_DRIFT",
                                f"matrix.experiments[{exp_id}].epistemic_locks.{flag} deve ser false",
                            )
                        )
                if exp_locks.get("promotion_blocked") is not True:
                    violations.append(
                        Violation(
                            "QNB_MATRIX_EXPERIMENT_PROMOTION_UNBLOCKED",
                            f"matrix.experiments[{exp_id}].epistemic_locks.promotion_blocked deve ser true",
                        )
                    )

            d02 = exp.get("d02_physical_statistical_profile")
            if (
                not isinstance(d02, dict)
                or d02.get("domain_code") != EXPECTED_MATRIX_DOMAIN_PROFILE
            ):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_D02_INVALID",
                        f"matrix.experiments[{exp_id}].d02_physical_statistical_profile inválido",
                    )
                )
            else:
                t_min = d02.get("temperature_min_k")
                t_max = d02.get("temperature_max_k")
                alpha = d02.get("alpha_max")
                power = d02.get("min_statistical_power")
                sample_sz = d02.get("min_sample_size")
                if not (
                    _is_finite_number(t_min) and _is_finite_number(t_max) and 0.0 < t_min < t_max
                ):
                    violations.append(
                        Violation(
                            "QNB_MATRIX_EXPERIMENT_D02_TEMP_INVALID",
                            f"matrix.experiments[{exp_id}] faixa térmica D02 inválida",
                        )
                    )
                if not (_is_finite_number(alpha) and 0.0 < alpha <= 0.05):
                    violations.append(
                        Violation(
                            "QNB_MATRIX_EXPERIMENT_D02_ALPHA_INVALID",
                            f"matrix.experiments[{exp_id}].alpha_max fora de (0, 0.05]",
                        )
                    )
                if not (_is_finite_number(power) and 0.8 <= power < 1.0):
                    violations.append(
                        Violation(
                            "QNB_MATRIX_EXPERIMENT_D02_POWER_INVALID",
                            f"matrix.experiments[{exp_id}].min_statistical_power fora de [0.8, 1.0)",
                        )
                    )
                if not (_is_strict_int(sample_sz) and sample_sz >= 30):
                    violations.append(
                        Violation(
                            "QNB_MATRIX_EXPERIMENT_D02_SAMPLE_INVALID",
                            f"matrix.experiments[{exp_id}].min_sample_size deve ser inteiro >= 30",
                        )
                    )

            nulls = exp.get("classical_null_models")
            if not isinstance(nulls, list) or not nulls:
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_NULL_MODELS_EMPTY",
                        f"matrix.experiments[{exp_id}].classical_null_models deve ser lista não vazia",
                    )
                )
            else:
                for n_idx, n_item in enumerate(nulls):
                    if (
                        not isinstance(n_item, dict)
                        or not isinstance(n_item.get("null_model_id"), str)
                        or not n_item["null_model_id"].startswith(f"{exp_id}-NULL-")
                        or n_item.get("mandatory") is not True
                    ):
                        violations.append(
                            Violation(
                                "QNB_MATRIX_EXPERIMENT_NULL_MODEL_INVALID",
                                f"matrix.experiments[{exp_id}].classical_null_models[{n_idx}] inválido",
                            )
                        )

            non_eq = exp.get("non_equivalence_to_entanglement")
            if (
                not isinstance(non_eq, dict)
                or non_eq.get("coherence_implies_entanglement") is not False
                or non_eq.get("classical_correlation_implies_entanglement") is not False
                or non_eq.get("entanglement_witness_required") is not True
            ):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_NON_EQUIV_DRIFT",
                        f"matrix.experiments[{exp_id}].non_equivalence_to_entanglement violado (QNB-I04)",
                    )
                )

            multi_lab = exp.get("multi_lab_replication")
            if (
                not isinstance(multi_lab, dict)
                or not _is_strict_int(multi_lab.get("min_independent_labs"))
                or multi_lab["min_independent_labs"] < 2
                or multi_lab.get("blinded_protocol_required") is not True
                or multi_lab.get("preregistration_required") is not True
                or multi_lab.get("independent_analysis_pipeline_required") is not True
                or multi_lab.get("raw_data_open_audit_required") is not True
                or multi_lab.get("single_lab_sufficient") is not False
            ):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_MULTI_LAB_DRIFT",
                        f"matrix.experiments[{exp_id}].multi_lab_replication violado (QNB-I07)",
                    )
                )

            inv_refs = exp.get("invariant_refs")
            if not isinstance(inv_refs, list) or set(inv_refs) != set(EXPECTED_INVARIANTS):
                violations.append(
                    Violation(
                        "QNB_MATRIX_EXPERIMENT_INVARIANTS_DRIFT",
                        f"matrix.experiments[{exp_id}].invariant_refs deve cobrir QNB-I01..QNB-I08",
                    )
                )

        if tuple(seen_exp_ids) != EXPECTED_MATRIX_EXPERIMENT_IDS:
            violations.append(
                Violation(
                    "QNB_MATRIX_EXPERIMENTS_SET_DRIFT",
                    f"matrix.experiments deve listar exatamente {list(EXPECTED_MATRIX_EXPERIMENT_IDS)}, "
                    f"obtido {seen_exp_ids!r}",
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
    experiment_matrix: dict[str, Any] | None = None,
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

    # Testes negativos de mutação da matriz experimental e aderência cruzada
    matrix_mutation_count = 0
    if experiment_matrix is not None:
        matrix_negative_cases: tuple[
            tuple[str, Callable[[dict[str, Any], dict[str, Any]], None]], ...
        ] = (
            (
                "neg_matrix_normative_state_frozen",
                lambda m, _s: m["normative_state"].__setitem__("SPECIFICATION", "FROZEN"),
            ),
            (
                "neg_matrix_epistemic_lock_architecture_freeze",
                lambda m, _s: m["epistemic_locks"].__setitem__("ARCHITECTURE_FREEZE", "AUTHORIZED"),
            ),
            (
                "neg_matrix_missing_subdomain",
                lambda m, _s: m["subdomains"].pop() and None,
            ),
            (
                "neg_matrix_protocol_empty_classical_nulls",
                lambda m, _s: m["experimental_protocols"][0].__setitem__(
                    "classical_null_models_required", []
                ),
            ),
            (
                "neg_matrix_experiment_single_lab_replication",
                lambda m, _s: m["experiments"][0]["multi_lab_replication"].__setitem__(
                    "min_independent_labs", 1
                ),
            ),
            (
                "neg_matrix_cross_adherence_drifted_e1_enum",
                lambda _m, s: s["properties"]["phenomenon_status"].__setitem__(
                    "enum",
                    [v for v in s["properties"]["phenomenon_status"]["enum"] if v != "NOT_TESTED"],
                ),
            ),
            (
                "neg_matrix_cross_adherence_missing_subdomain_enum",
                lambda _m, s: s["properties"].pop("subdomain_id") and None,
            ),
        )
        for label, mutator in matrix_negative_cases:
            mutated_matrix = copy.deepcopy(experiment_matrix)
            mutated_schema = copy.deepcopy(evidence_schema)
            mutator(mutated_matrix, mutated_schema)
            matrix_mutation_count += 1
            if not validate_experiment_matrix(mutated_matrix, mutated_schema, provenance_schema):
                violations.append(
                    Violation(
                        "SELF_TEST_MATRIX_MUTATION_ACCEPTED",
                        f"mutação negativa da matriz {label} deveria falhar fechado",
                    )
                )

    total_cases = (
        len(positive_cases)
        + len(negative_cases)
        + len(parser_negative_cases)
        + schema_mutation_count
        + matrix_mutation_count
    )
    summary = {
        "matrix_mutation_cases": matrix_mutation_count,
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
        help=(
            "Valida o schema AACA-QNB-EVIDENCE-001, sua composição com AOS-PROVENANCE-001 "
            "e a matriz experimental AACA-QNB-EXPERIMENT-MATRIX-v0.1."
        ),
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

        experiment_matrix: dict[str, Any] | None = None
        if run_check or run_selftest:
            experiment_matrix, matrix_sha = load_strict_json_file(repo_root / MATRIX_REL)
            matrix_jcs_sha256 = compute_jcs_sha256(experiment_matrix)
            artifacts_meta.append(
                {
                    "matrix_jcs_sha256": matrix_jcs_sha256,
                    "path": MATRIX_REL.as_posix(),
                    "sha256": matrix_sha,
                }
            )
            matrix_violations = validate_experiment_matrix(
                experiment_matrix,
                evidence_schema,
                provenance_schema,
            )
            checks_summary["aaca_qnb_experiment_matrix"] = {
                "matrix_jcs_sha256": matrix_jcs_sha256,
                "passed": len(matrix_violations) == 0,
                "violation_count": len(matrix_violations),
            }
            violations.extend(matrix_violations)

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
                experiment_matrix=experiment_matrix,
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
