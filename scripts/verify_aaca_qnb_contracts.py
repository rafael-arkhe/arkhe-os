#!/usr/bin/env python3
"""Verificador CLI offline fail-closed para os contratos AACA-QNB do Arkhe-OS.

Valida em modo determinístico, 100% offline e compatível com `python3 -O` (sem uso de
`assert` em nenhuma verificação):

1. `--check-contracts`: valida o contrato fechado
   `docs/contracts/AACA-QNB-EVIDENCE-001.schema.json`, sua dependência somente-leitura
   `docs/contracts/AOS-PROVENANCE-001.schema.json` e a matriz experimental normativa
   fechada `docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`:
   - conformidade JSON Schema Draft 2020-12 (`Draft202012Validator.check_schema`);
   - fechamento recursivo de objetos estruturais (`additionalProperties: false`);
   - separação dos 3 eixos independentes (`E1`: `phenomenon_status`,
     `E2`: `mechanism_status`, `E3`: `cognitive_function_status`);
   - declaração completa dos 8 invariantes `QNB-I01..QNB-I08`, travas epistêmicas
     fail-closed, fronteiras de não-duplicação (`5AbRU8ztsm4`, `KznDTqcAhNc`,
     `DSqVlhPf-uU`) e composição por `$ref` imutável para
     `AOS-PROVENANCE-001.schema.json`;
   - integridade da matriz experimental `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`
     (`QNB-01..QNB-08`, protocolos `QNB-EXP-01..05`, bancadas `QNB-BENCH-01..08`,
     envelope `D02`, modelos nulos clássicos, não-equivalência a emaranhamento,
     replicação multi-laboratório `>= 2`, aderência cruzada não-vacuosa com
     `AACA-QNB-EVIDENCE-001.schema.json` e `AOS-PROVENANCE-001.schema.json`, e
     digest canônico RFC 8785 JCS SHA-256 `matrix_jcs_sha256`).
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
EXPERIMENT_MATRIX_REL = Path("docs/contracts/AACA-QNB-EXPERIMENT-MATRIX-v0.1.json")

EXPECTED_MATRIX_CONTRACT_ID = "AACA-QNB-EXPERIMENT-MATRIX-v0.1"
EXPECTED_MATRIX_SCHEMA_VERSION = "arkhe.aaca.qnb_experiment_matrix.v0.1"
EXPECTED_DOMAIN_PROFILE_REF = "D02"
EXPECTED_MATRIX_NORMATIVE_STATE: dict[str, str] = {
    "IMPLEMENTATION": "NOT_APPLICABLE",
    "SPECIFICATION": "NOT_FROZEN",
}
EXPECTED_SUBDOMAIN_COUNT = 8
EXPECTED_PROTOCOL_COUNT = 5
MIN_REPLICATION_LABS = 2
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
EXPECTED_EXPERIMENT_IDS: tuple[str, ...] = tuple(f"QNB-BENCH-{i:02d}" for i in range(1, 9))
EXPECTED_SUBDOMAIN_NAMES: dict[str, str] = {
    "QNB-01": "Myelin Electrodynamics",
    "QNB-02": "Microtubule Biophysics",
    "QNB-03": "Quantum Photonics",
    "QNB-04": "Radical Pair Dynamics",
    "QNB-05": "Quantum Coherence",
    "QNB-06": "Molecular Resonance",
    "QNB-07": "Neuronal Information Transfer",
    "QNB-08": "Cognitive Causality",
}
EXPECTED_INITIAL_EVIDENCE_LEVELS: dict[str, str] = {
    "E1": "NOT_TESTED",
    "E2": "NOT_PROPOSED",
    "E3": "NOT_PROPOSED",
}
EXPECTED_EVIDENCE_AXIS_ENUMS: dict[str, tuple[str, ...]] = {
    "E1": EXPECTED_PHENOMENON_STATUSES,
    "E2": EXPECTED_MECHANISM_STATUSES,
    "E3": EXPECTED_COGNITIVE_FUNCTION_STATUSES,
}
EXPECTED_PROTOCOL_IDS: tuple[str, ...] = tuple(f"QNB-EXP-{i:02d}" for i in range(1, 6))
EXPECTED_PROTOCOL_KEYS: dict[str, str] = {
    "QNB-EXP-01": "myelin_photonic_cavity",
    "QNB-EXP-02": "myelin_photon_entanglement",
    "QNB-EXP-03": "microtubule_oscillations",
    "QNB-EXP-04": "tubulin_entanglement",
    "QNB-EXP-05": "memory_cognitive_integration",
}
REQUIRED_MATRIX_INVARIANTS: tuple[str, ...] = (
    "QNB-I03",
    "QNB-I04",
    "QNB-I05",
    "QNB-I06",
    "QNB-I07",
)
REQUIRED_MATRIX_EPISTEMIC_LOCKS: dict[str, str] = {
    "EXPERIMENTAL_PROTOCOLS": "NOT_ESTABLISHED",
    "INDEPENDENT_REPLICATION": "NOT_ESTABLISHED",
    "ARCHITECTURE_FREEZE": "NOT_AUTHORIZED",
}
REQUIRED_AACA_DOMAINS: tuple[str, ...] = ("D02", "D03", "D04", "D11")
EXPECTED_MATRIX_BOUNDARY_LOOPS: dict[str, str] = {
    "reality_compiler": "yCnepnbMC1c",
    "exp_qnp": "DSqVlhPf-uU",
    "computacao_quantica": "iY9itmBSEs0",
    "biomedical": "KznDTqcAhNc",
    "arkhe_qgen": "5AbRU8ztsm4",
    "biomedical_evidence": "KznDTqcAhNc",
    "experimental_quantum_nanophotonics": "DSqVlhPf-uU",
}
EXPECTED_NON_DUPLICATION_LOOPS: dict[str, str] = {
    "arkhe_qgen": "5AbRU8ztsm4",
    "biomedical_evidence": "KznDTqcAhNc",
    "experimental_quantum_nanophotonics": "DSqVlhPf-uU",
}
FORBIDDEN_PROMOTION_FLAGS: tuple[str, ...] = (
    "compiled_in_reality_ir",
    "authority_eligible",
    "entanglement_established",
    "production_promoted",
)
FORBIDDEN_PT_PT_TERMS: tuple[str, ...] = (
    "ficheiro",
    "registo",
    "artefacto",
    "controlo",
    "utilizador",
)
ALLOWED_TARGET_EXTENSIONS: frozenset[str] = frozenset({"RealityIR.Physical", "RealityIR.Quantum"})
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


def _fail(message: str) -> None:
    """Lança erro fail-closed sem depender de `assert` (seguro sob `python3 -O`)."""
    raise ValueError(f"FAIL_CLOSED: {message}")


def _require_dict(value: Any, path: str) -> dict[str, Any]:
    if not isinstance(value, dict):
        _fail(f"{path} deve ser um objeto JSON.")
    return value


def _require_list(value: Any, path: str) -> list[Any]:
    if not isinstance(value, list):
        _fail(f"{path} deve ser uma lista JSON.")
    return value


def _require_bool(value: Any, expected: bool, path: str) -> None:
    if not isinstance(value, bool) or value is not expected:
        _fail(f"{path} deve ser estritamente {expected!r}; obtido {value!r}.")


def _require_non_empty_str(value: Any, path: str) -> str:
    if not isinstance(value, str) or not value.strip():
        _fail(f"{path} deve ser uma string não vazia.")
    return value


def _require_non_empty_str_list(value: Any, path: str) -> list[str]:
    if not isinstance(value, list) or not value:
        _fail(f"{path} deve ser uma lista não vazia de strings.")
    result: list[str] = []
    for idx, item in enumerate(value):
        result.append(_require_non_empty_str(item, f"{path}[{idx}]"))
    return result


def _require_finite_number(value: Any, path: str) -> float:
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        _fail(f"{path} deve ser numérico finito; obtido {value!r}.")
    num = float(value)
    if not math.isfinite(num):
        _fail(f"{path} deve ser finito; obtido {value!r}.")
    return num


def _require_positive_int(value: Any, path: str, *, minimum: int = 1) -> int:
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        _fail(f"{path} deve ser inteiro >= {minimum}; obtido {value!r}.")
    return value


def _require_min_int(value: Any, minimum: int, path: str) -> int:
    return _require_positive_int(value, path, minimum=minimum)


def _validate_pt_br_text(text: str, path: str) -> None:
    lowered = text.lower()
    for term in FORBIDDEN_PT_PT_TERMS:
        if re.search(rf"\b{re.escape(term)}\b", lowered):
            _fail(f"{path} contém termo pt-PT proibido: {term!r}.")


def _extract_schema_enums(node: Any, key_name: str, found: list[list[Any]]) -> None:
    """Coleta recursivamente listas `enum` declaradas sob uma propriedade específica.

    Ignora sub-schemas condicionais (`if`, `then`, `else`) e metadados `x-arkhe-contract`
    para não confundir restrições condicionais em `allOf` com definições de propriedades.
    """
    if isinstance(node, dict):
        prop = node.get(key_name)
        if isinstance(prop, dict) and isinstance(prop.get("enum"), list):
            found.append(prop["enum"])
        for key, value in node.items():
            if key in ("if", "then", "else", "x-arkhe-contract"):
                continue
            _extract_schema_enums(value, key_name, found)
    elif isinstance(node, list):
        for item in node:
            _extract_schema_enums(item, key_name, found)


def load_experiment_matrix_strict(
    repo_root: Path = REPO_ROOT_DEFAULT,
) -> tuple[dict[str, Any], str]:
    """Lê `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json` em modo estrito fail-closed."""
    path = repo_root / EXPERIMENT_MATRIX_REL
    if not path.is_file():
        _fail(f"matriz ausente em {EXPERIMENT_MATRIX_REL.as_posix()}.")
    try:
        raw_bytes = path.read_bytes()
    except OSError as exc:
        _fail(f"falha ao ler matriz {EXPERIMENT_MATRIX_REL.as_posix()}: {exc}")
    if raw_bytes.startswith(b"\xef\xbb\xbf"):
        _fail(f"UTF-8 BOM proibido em {EXPERIMENT_MATRIX_REL.as_posix()}.")
    try:
        raw_text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        _fail(f"UTF-8 inválido em {EXPERIMENT_MATRIX_REL.as_posix()}: {exc}")
    try:
        parsed = loads_strict_json_object(raw_text, EXPERIMENT_MATRIX_REL.as_posix())
    except AacaQnbVerifierError as exc:
        _fail(str(exc))
    return _require_dict(parsed, "$"), raw_text


def validate_cross_adherence_with_evidence_schema(
    matrix: dict[str, Any],
    *,
    repo_root: Path = REPO_ROOT_DEFAULT,
    evidence_schema: dict[str, Any] | None = None,
    provenance_schema: dict[str, Any] | None = None,
) -> None:
    """Valida aderência cruzada com `AOS-PROVENANCE-001.schema.json` e `AACA-QNB-EVIDENCE-001.schema.json`."""
    root = _require_dict(matrix, "$")

    if root.get("parent_evidence_contract_id") != CONTRACT_ID:
        _fail(
            f"parent_evidence_contract_id deve ser {CONTRACT_ID!r}; "
            f"obtido {root.get('parent_evidence_contract_id')!r}."
        )
    if root.get("parent_evidence_schema_rel_path") != EVIDENCE_SCHEMA_REL.as_posix():
        _fail(
            f"parent_evidence_schema_rel_path deve ser {EVIDENCE_SCHEMA_REL.as_posix()!r}; "
            f"obtido {root.get('parent_evidence_schema_rel_path')!r}."
        )

    refs = _require_dict(root.get("immutable_contract_refs"), "immutable_contract_refs")
    evidence_ref = _require_non_empty_str(
        refs.get("aaca_qnb_evidence_contract_id"),
        "immutable_contract_refs.aaca_qnb_evidence_contract_id",
    )
    if evidence_ref != EXPECTED_EVIDENCE_SCHEMA_ID:
        _fail(
            "immutable_contract_refs.aaca_qnb_evidence_contract_id deve ser "
            f"{EXPECTED_EVIDENCE_SCHEMA_ID!r}; obtido {evidence_ref!r}."
        )
    provenance_ref = _require_non_empty_str(
        refs.get("provenance_contract_id"),
        "immutable_contract_refs.provenance_contract_id",
    )
    if provenance_ref != EXPECTED_PROVENANCE_SCHEMA_ID:
        _fail(
            "immutable_contract_refs.provenance_contract_id deve ser "
            f"{EXPECTED_PROVENANCE_SCHEMA_ID!r}; obtido {provenance_ref!r}."
        )

    if provenance_schema is None:
        provenance_path = repo_root / PROVENANCE_SCHEMA_REL
        if not provenance_path.is_file():
            _fail(f"schema de proveniência ausente: {PROVENANCE_SCHEMA_REL.as_posix()}.")
        try:
            provenance_schema, _ = load_strict_json_file(provenance_path)
        except AacaQnbVerifierError as exc:
            _fail(str(exc))
    if provenance_schema.get("$id") != EXPECTED_PROVENANCE_SCHEMA_ID:
        _fail(
            f"$id de AOS-PROVENANCE-001.schema.json divergente: {provenance_schema.get('$id')!r}."
        )

    if evidence_schema is None:
        evidence_schema_path = repo_root / EVIDENCE_SCHEMA_REL
        if not evidence_schema_path.is_file():
            _fail(
                "aderência cruzada violada: schema de evidência ausente em "
                f"{EVIDENCE_SCHEMA_REL.as_posix()}."
            )
        try:
            evidence_schema, _ = load_strict_json_file(evidence_schema_path)
        except AacaQnbVerifierError as exc:
            _fail(str(exc))
    schema_id = evidence_schema.get("$id")
    if schema_id != evidence_ref:
        _fail(
            "aderência cruzada violada: $id de AACA-QNB-EVIDENCE-001.schema.json "
            f"({schema_id!r}) diverge de immutable_contract_refs ({evidence_ref!r})."
        )

    evidence_props = _require_dict(
        evidence_schema.get("properties"),
        "AACA-QNB-EVIDENCE-001.schema.json.properties",
    )
    evidence_required = _require_list(
        evidence_schema.get("required"),
        "AACA-QNB-EVIDENCE-001.schema.json.required",
    )
    if "subdomain_id" not in evidence_required:
        _fail(
            "aderência cruzada violada: AACA-QNB-EVIDENCE-001.schema.json deve exigir "
            "subdomain_id em required."
        )

    subdomain_enums: list[list[Any]] = []
    _extract_schema_enums(evidence_props, "subdomain_id", subdomain_enums)
    if len(subdomain_enums) < 1:
        _fail(
            "aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
            "subdomain_id em AACA-QNB-EVIDENCE-001.schema.json."
        )
    for enum_values in subdomain_enums:
        if set(enum_values) != set(EXPECTED_SUBDOMAIN_IDS):
            _fail(
                "aderência cruzada violada: enum de subdomain_id em "
                f"AACA-QNB-EVIDENCE-001.schema.json ({enum_values!r}) diverge de "
                f"{list(EXPECTED_SUBDOMAIN_IDS)}."
            )

    baseline_policy = _require_dict(
        root.get("evidence_tier_baseline_policy"),
        "evidence_tier_baseline_policy",
    )
    initial_levels = _require_dict(
        baseline_policy.get("initial_levels"),
        "evidence_tier_baseline_policy.initial_levels",
    )

    for level_key, prop_name in EXPECTED_AXES.items():
        if level_key not in initial_levels:
            _fail(
                "aderência cruzada violada: nível inicial ausente em "
                f"evidence_tier_baseline_policy.initial_levels para {level_key!r}."
            )
        expected_initial = initial_levels[level_key]
        level_enums: list[list[Any]] = []
        _extract_schema_enums(evidence_props, prop_name, level_enums)
        if len(level_enums) < 1:
            _fail(
                "aderência cruzada violada (anti-vacuidade): nenhum enum encontrado para "
                f"{prop_name!r} ({level_key}) em AACA-QNB-EVIDENCE-001.schema.json."
            )
        for enum_values in level_enums:
            if expected_initial not in enum_values:
                _fail(
                    f"aderência cruzada violada: valor inicial {expected_initial!r} de "
                    f"{level_key} ({prop_name}) ausente no enum de "
                    "AACA-QNB-EVIDENCE-001.schema.json."
                )
            if tuple(enum_values) != EXPECTED_EVIDENCE_AXIS_ENUMS[level_key]:
                _fail(
                    f"aderência cruzada violada: enum de {prop_name!r} ({level_key}) em "
                    f"AACA-QNB-EVIDENCE-001.schema.json ({enum_values!r}) diverge do "
                    f"canônico {list(EXPECTED_EVIDENCE_AXIS_ENUMS[level_key])}."
                )


def _validate_d02_profile(profile: Any, path: str) -> None:
    node = _require_dict(profile, path)
    if node.get("domain_code") != EXPECTED_DOMAIN_PROFILE_REF:
        _fail(f"{path}.domain_code deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

    t_min = _require_finite_number(node.get("temperature_min_k"), f"{path}.temperature_min_k")
    t_max = _require_finite_number(node.get("temperature_max_k"), f"{path}.temperature_max_k")
    if t_min <= 0.0 or t_max <= t_min:
        _fail(f"{path} exige 0 < temperature_min_k < temperature_max_k; obtido ({t_min}, {t_max}).")

    decoherence = _require_finite_number(
        node.get("expected_decoherence_max_s"), f"{path}.expected_decoherence_max_s"
    )
    if decoherence <= 0.0:
        _fail(f"{path}.expected_decoherence_max_s deve ser > 0.")

    obs_win = _require_finite_number(
        node.get("observation_window_min_s"), f"{path}.observation_window_min_s"
    )
    if obs_win <= 0.0:
        _fail(f"{path}.observation_window_min_s deve ser > 0.")

    min_snr = _require_finite_number(node.get("min_snr_db"), f"{path}.min_snr_db")
    if min_snr <= 0.0:
        _fail(f"{path}.min_snr_db deve ser > 0.")

    _require_positive_int(node.get("min_sample_size"), f"{path}.min_sample_size", minimum=30)

    alpha_max = _require_finite_number(node.get("alpha_max"), f"{path}.alpha_max")
    if not (0.0 < alpha_max <= 0.05):
        _fail(f"{path}.alpha_max deve estar em (0, 0.05]; obtido {alpha_max!r}.")

    power = _require_finite_number(
        node.get("min_statistical_power"), f"{path}.min_statistical_power"
    )
    if not (0.8 <= power < 1.0):
        _fail(f"{path}.min_statistical_power deve estar em [0.8, 1.0); obtido {power!r}.")

    _require_non_empty_str(node.get("primary_observable"), f"{path}.primary_observable")


def _validate_classical_null_models(models: Any, exp_id: str, path: str) -> None:
    items = _require_list(models, path)
    if not items:
        _fail(f"{path} deve declarar ao menos um modelo nulo clássico obrigatório (QNB-I03).")

    seen_ids: set[str] = set()
    for idx, raw_item in enumerate(items):
        item_path = f"{path}[{idx}]"
        item = _require_dict(raw_item, item_path)
        null_id = _require_non_empty_str(item.get("null_model_id"), f"{item_path}.null_model_id")
        if not null_id.startswith(f"{exp_id}-NULL-"):
            _fail(
                f"{item_path}.null_model_id deve iniciar com '{exp_id}-NULL-'; obtido {null_id!r}."
            )
        if null_id in seen_ids:
            _fail(f"{item_path}.null_model_id duplicado: {null_id!r}.")
        seen_ids.add(null_id)
        _require_non_empty_str(item.get("mechanism"), f"{item_path}.mechanism")
        _require_non_empty_str(
            item.get("falsification_criterion"), f"{item_path}.falsification_criterion"
        )
        _require_bool(item.get("mandatory"), True, f"{item_path}.mandatory")


def _validate_non_equivalence_to_entanglement(section: Any, path: str) -> None:
    node = _require_dict(section, path)
    _require_bool(
        node.get("coherence_implies_entanglement"),
        False,
        f"{path}.coherence_implies_entanglement",
    )
    _require_bool(
        node.get("classical_correlation_implies_entanglement"),
        False,
        f"{path}.classical_correlation_implies_entanglement",
    )
    _require_bool(
        node.get("entanglement_witness_required"),
        True,
        f"{path}.entanglement_witness_required",
    )
    signatures = _require_list(node.get("confounding_signatures"), f"{path}.confounding_signatures")
    if not signatures or any(not isinstance(s, str) or not s.strip() for s in signatures):
        _fail(f"{path}.confounding_signatures deve listar assinaturas confundidoras não vazias.")
    _require_non_empty_str(node.get("rationale"), f"{path}.rationale")


def _validate_multi_lab_replication(section: Any, path: str) -> None:
    node = _require_dict(section, path)
    _require_positive_int(
        node.get("min_independent_labs"), f"{path}.min_independent_labs", minimum=2
    )
    _require_bool(node.get("blinded_protocol_required"), True, f"{path}.blinded_protocol_required")
    _require_bool(node.get("preregistration_required"), True, f"{path}.preregistration_required")
    _require_bool(
        node.get("independent_analysis_pipeline_required"),
        True,
        f"{path}.independent_analysis_pipeline_required",
    )
    _require_bool(
        node.get("raw_data_open_audit_required"),
        True,
        f"{path}.raw_data_open_audit_required",
    )
    _require_bool(node.get("single_lab_sufficient"), False, f"{path}.single_lab_sufficient")


def validate_aaca_qnb_experiment_matrix(
    matrix: dict[str, Any],
    *,
    raw_text: str | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
    evidence_schema: dict[str, Any] | None = None,
    provenance_schema: dict[str, Any] | None = None,
) -> None:
    """Validador puro fail-closed para `AACA-QNB-EXPERIMENT-MATRIX-v0.1.json`."""
    root = _require_dict(matrix, "$")

    if raw_text is not None:
        _validate_pt_br_text(raw_text, "$")
    else:
        _validate_pt_br_text(json.dumps(root, ensure_ascii=False), "$")

    if root.get("contract_id") != EXPECTED_MATRIX_CONTRACT_ID:
        _fail(f"contract_id divergente: esperado {EXPECTED_MATRIX_CONTRACT_ID!r}.")
    if root.get("schema_version") != EXPECTED_MATRIX_SCHEMA_VERSION:
        _fail(f"schema_version divergente: esperado {EXPECTED_MATRIX_SCHEMA_VERSION!r}.")
    if root.get("status") != "NORMATIVE_CLOSED_MATRIX":
        _fail(f"status deve ser 'NORMATIVE_CLOSED_MATRIX'; obtido {root.get('status')!r}.")
    if root.get("domain_profile_ref") != EXPECTED_DOMAIN_PROFILE_REF:
        _fail(f"domain_profile_ref deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

    validate_cross_adherence_with_evidence_schema(
        root,
        repo_root=repo_root,
        evidence_schema=evidence_schema,
        provenance_schema=provenance_schema,
    )

    # Travas normativas na raiz
    normative_state = _require_dict(root.get("normative_state"), "$.normative_state")
    for key, expected_val in EXPECTED_MATRIX_NORMATIVE_STATE.items():
        if normative_state.get(key) != expected_val:
            _fail(
                f"$.normative_state.{key} deve ser {expected_val!r}; "
                f"obtido {normative_state.get(key)!r}."
            )

    # Travas epistêmicas na raiz
    locks = _require_dict(root.get("epistemic_locks"), "$.epistemic_locks")
    for lock_key, expected_val in REQUIRED_MATRIX_EPISTEMIC_LOCKS.items():
        if locks.get(lock_key) != expected_val:
            _fail(
                f"epistemic_locks.{lock_key} deve ser {expected_val!r}; "
                f"obtido {locks.get(lock_key)!r}."
            )
    _require_positive_int(
        locks.get("closed_experiment_count"), "$.epistemic_locks.closed_experiment_count", minimum=8
    )
    if locks.get("closed_experiment_count") != len(EXPECTED_EXPERIMENT_IDS):
        _fail("$.epistemic_locks.closed_experiment_count deve ser exatamente 8.")
    if locks.get("closed_subdomain_count") != EXPECTED_SUBDOMAIN_COUNT:
        _fail(f"epistemic_locks.closed_subdomain_count deve ser {EXPECTED_SUBDOMAIN_COUNT}.")
    if locks.get("closed_protocol_count") != EXPECTED_PROTOCOL_COUNT:
        _fail(f"epistemic_locks.closed_protocol_count deve ser {EXPECTED_PROTOCOL_COUNT}.")
    _require_min_int(
        locks.get("multi_lab_replication_min_labs"),
        MIN_REPLICATION_LABS,
        "epistemic_locks.multi_lab_replication_min_labs",
    )
    for false_lock in (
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
    ):
        _require_bool(locks.get(false_lock), False, f"$.epistemic_locks.{false_lock}")

    forbidden_flags = _require_list(
        locks.get("forbidden_promotion_flags"), "$.epistemic_locks.forbidden_promotion_flags"
    )
    if set(forbidden_flags) != set(FORBIDDEN_PROMOTION_FLAGS):
        _fail(
            f"$.epistemic_locks.forbidden_promotion_flags deve conter exatamente "
            f"{list(FORBIDDEN_PROMOTION_FLAGS)}; obtido {forbidden_flags!r}."
        )

    # Política de linha de base E1/E2/E3
    baseline_policy = _require_dict(
        root.get("evidence_tier_baseline_policy"),
        "evidence_tier_baseline_policy",
    )
    initial_levels = _require_dict(
        baseline_policy.get("initial_levels"),
        "evidence_tier_baseline_policy.initial_levels",
    )
    if initial_levels != EXPECTED_INITIAL_EVIDENCE_LEVELS:
        _fail(
            "evidence_tier_baseline_policy.initial_levels deve ser "
            f"{EXPECTED_INITIAL_EVIDENCE_LEVELS!r}; obtido {initial_levels!r}."
        )
    _require_bool(
        baseline_policy.get("implicit_promotion_allowed"),
        False,
        "evidence_tier_baseline_policy.implicit_promotion_allowed",
    )

    # Invariantes QNB-I01..QNB-I08 e registro QNB-I03..QNB-I07
    invariants = _require_dict(root.get("invariants"), "$.invariants")
    if set(invariants.keys()) != set(EXPECTED_INVARIANTS):
        _fail(
            f"$.invariants deve cobrir exatamente {list(EXPECTED_INVARIANTS)}; "
            f"obtido {sorted(invariants.keys())!r}."
        )
    for inv_id in EXPECTED_INVARIANTS:
        inv_node = _require_dict(invariants.get(inv_id), f"$.invariants.{inv_id}")
        _require_non_empty_str(inv_node.get("title"), f"$.invariants.{inv_id}.title")
        _require_non_empty_str(inv_node.get("rule"), f"$.invariants.{inv_id}.rule")
        if inv_node.get("enforcement") != "FAIL_CLOSED":
            _fail(f"$.invariants.{inv_id}.enforcement deve ser 'FAIL_CLOSED'.")

    inv_registry = _require_dict(root.get("invariants_registry"), "invariants_registry")
    if not set(REQUIRED_MATRIX_INVARIANTS).issubset(set(inv_registry.keys())):
        missing_inv = sorted(set(REQUIRED_MATRIX_INVARIANTS) - set(inv_registry.keys()))
        _fail(f"invariants_registry sem invariantes obrigatórios: {missing_inv}.")
    for inv_id in REQUIRED_MATRIX_INVARIANTS:
        _require_non_empty_str(inv_registry.get(inv_id), f"invariants_registry.{inv_id}")

    # Mapeamento de integração AACA (D02, D03, D04 sem dependência obrigatória da AGI, D11)
    aaca_map = _require_dict(root.get("aaca_integration_mapping"), "aaca_integration_mapping")
    if set(aaca_map.keys()) != set(REQUIRED_AACA_DOMAINS):
        _fail(
            "aaca_integration_mapping deve conter exatamente os domínios "
            f"{list(REQUIRED_AACA_DOMAINS)}; obtido {sorted(aaca_map.keys())}."
        )
    for dom_code in REQUIRED_AACA_DOMAINS:
        dom_node = _require_dict(aaca_map.get(dom_code), f"aaca_integration_mapping.{dom_code}")
        if dom_node.get("domain_code") != dom_code:
            _fail(f"aaca_integration_mapping.{dom_code}.domain_code deve ser {dom_code!r}.")
        _require_non_empty_str(
            dom_node.get("coupling_mode"),
            f"aaca_integration_mapping.{dom_code}.coupling_mode",
        )
        _require_bool(
            dom_node.get("mandatory_agi_dependency"),
            False,
            f"aaca_integration_mapping.{dom_code}.mandatory_agi_dependency",
        )
        _require_non_empty_str(
            dom_node.get("boundary_rule"),
            f"aaca_integration_mapping.{dom_code}.boundary_rule",
        )
    _require_bool(
        aaca_map["D04"].get("agi_core_depends_on_qnb"),
        False,
        "aaca_integration_mapping.D04.agi_core_depends_on_qnb",
    )

    # Fronteira de não-duplicação
    boundaries = _require_dict(root.get("boundary_non_duplication"), "$.boundary_non_duplication")
    if set(boundaries.keys()) != set(EXPECTED_MATRIX_BOUNDARY_LOOPS.keys()):
        _fail(
            "$.boundary_non_duplication deve conter exatamente "
            f"{sorted(EXPECTED_MATRIX_BOUNDARY_LOOPS.keys())}; obtido {sorted(boundaries.keys())}."
        )
    for boundary_key, expected_loop_id in EXPECTED_MATRIX_BOUNDARY_LOOPS.items():
        b_node = _require_dict(
            boundaries.get(boundary_key), f"$.boundary_non_duplication.{boundary_key}"
        )
        if b_node.get("loop_id") != expected_loop_id:
            _fail(
                f"$.boundary_non_duplication.{boundary_key}.loop_id esperado="
                f"{expected_loop_id!r}, obtido={b_node.get('loop_id')!r}."
            )
        _require_bool(
            b_node.get("replaces_loop"),
            False,
            f"$.boundary_non_duplication.{boundary_key}.replaces_loop",
        )
        _require_non_empty_str(
            b_node.get("boundary_rule"),
            f"$.boundary_non_duplication.{boundary_key}.boundary_rule",
        )

    # Validação dos 8 subdomínios (QNB-01..QNB-08)
    subdomains = root.get("subdomains")
    if not isinstance(subdomains, list):
        _fail("subdomains deve ser uma lista JSON.")
    if len(subdomains) != EXPECTED_SUBDOMAIN_COUNT:
        _fail(
            f"subdomains deve conter exatamente {EXPECTED_SUBDOMAIN_COUNT} subdomínios; "
            f"obtido {len(subdomains)}."
        )

    seen_subdomains: set[str] = set()
    for idx, raw_sub in enumerate(subdomains):
        sub = _require_dict(raw_sub, f"subdomains[{idx}]")
        sub_id = _require_non_empty_str(sub.get("subdomain_id"), f"subdomains[{idx}].subdomain_id")
        if sub_id not in EXPECTED_SUBDOMAIN_NAMES:
            _fail(f"subdomains[{idx}].subdomain_id inválido: {sub_id!r}.")
        if sub_id in seen_subdomains:
            _fail(f"subdomain_id duplicado na matriz: {sub_id!r}.")
        seen_subdomains.add(sub_id)

        expected_name = EXPECTED_SUBDOMAIN_NAMES[sub_id]
        if sub.get("name") != expected_name:
            _fail(
                f"subdomains[{sub_id}].name deve ser {expected_name!r}; obtido {sub.get('name')!r}."
            )
        _require_non_empty_str(sub.get("title_pt_br"), f"subdomains[{sub_id}].title_pt_br")
        _require_non_empty_str(sub.get("scope_summary"), f"subdomains[{sub_id}].scope_summary")

        levels = _require_dict(sub.get("evidence_levels"), f"subdomains[{sub_id}].evidence_levels")
        if levels != EXPECTED_INITIAL_EVIDENCE_LEVELS:
            _fail(
                f"subdomains[{sub_id}].evidence_levels deve ser "
                f"{EXPECTED_INITIAL_EVIDENCE_LEVELS!r} (sem promoção implícita); "
                f"obtido {levels!r}."
            )
        _require_bool(
            sub.get("implicit_promotion_allowed"),
            False,
            f"subdomains[{sub_id}].implicit_promotion_allowed",
        )
        _require_bool(
            sub.get("promotion_blocked"),
            True,
            f"subdomains[{sub_id}].promotion_blocked",
        )
        _require_bool(
            sub.get("authority_eligible"),
            False,
            f"subdomains[{sub_id}].authority_eligible",
        )
        covered_by = _require_non_empty_str_list(
            sub.get("covered_by_protocols"),
            f"subdomains[{sub_id}].covered_by_protocols",
        )
        for proto_ref in covered_by:
            if proto_ref not in EXPECTED_PROTOCOL_KEYS:
                _fail(f"subdomains[{sub_id}].covered_by_protocols referencia {proto_ref!r}.")

    if seen_subdomains != set(EXPECTED_SUBDOMAIN_IDS):
        missing = sorted(set(EXPECTED_SUBDOMAIN_IDS) - seen_subdomains)
        _fail(f"subdomínios ausentes na matriz: {missing}.")

    # Validação dos 5 protocolos experimentais obrigatórios (QNB-EXP-01..QNB-EXP-05)
    protocols = root.get("experimental_protocols")
    if not isinstance(protocols, list):
        _fail("experimental_protocols deve ser uma lista JSON.")
    if len(protocols) != EXPECTED_PROTOCOL_COUNT:
        _fail(
            f"experimental_protocols deve conter exatamente {EXPECTED_PROTOCOL_COUNT} protocolos; "
            f"obtido {len(protocols)}."
        )

    seen_protocols: set[str] = set()
    covered_subdomains_by_protocols: set[str] = set()
    for idx, raw_proto in enumerate(protocols):
        proto = _require_dict(raw_proto, f"experimental_protocols[{idx}]")
        proto_id = _require_non_empty_str(
            proto.get("protocol_id"),
            f"experimental_protocols[{idx}].protocol_id",
        )
        if proto_id not in EXPECTED_PROTOCOL_KEYS:
            _fail(f"experimental_protocols[{idx}].protocol_id inválido: {proto_id!r}.")
        if proto_id in seen_protocols:
            _fail(f"protocol_id duplicado na matriz: {proto_id!r}.")
        seen_protocols.add(proto_id)

        expected_key = EXPECTED_PROTOCOL_KEYS[proto_id]
        if proto.get("protocol_key") != expected_key:
            _fail(
                f"experimental_protocols[{proto_id}].protocol_key deve ser {expected_key!r}; "
                f"obtido {proto.get('protocol_key')!r}."
            )
        _require_non_empty_str(proto.get("title"), f"experimental_protocols[{proto_id}].title")
        _require_non_empty_str(
            proto.get("modality"),
            f"experimental_protocols[{proto_id}].modality",
        )
        if proto.get("status") != "NOT_ESTABLISHED":
            _fail(
                f"experimental_protocols[{proto_id}].status deve ser 'NOT_ESTABLISHED'; "
                f"obtido {proto.get('status')!r}."
            )

        targets = _require_non_empty_str_list(
            proto.get("target_subdomains"),
            f"experimental_protocols[{proto_id}].target_subdomains",
        )
        for target_sub in targets:
            if target_sub not in EXPECTED_SUBDOMAIN_NAMES:
                _fail(
                    f"experimental_protocols[{proto_id}].target_subdomains inválido: {target_sub!r}."
                )
            covered_subdomains_by_protocols.add(target_sub)

        _require_non_empty_str_list(
            proto.get("classical_null_models_required"),
            f"experimental_protocols[{proto_id}].classical_null_models_required",
        )
        _require_non_empty_str_list(
            proto.get("forbidden_conflations"),
            f"experimental_protocols[{proto_id}].forbidden_conflations",
        )
        _require_non_empty_str_list(
            proto.get("physiological_controls"),
            f"experimental_protocols[{proto_id}].physiological_controls",
        )
        _require_non_empty_str_list(
            proto.get("causal_identification_requirements"),
            f"experimental_protocols[{proto_id}].causal_identification_requirements",
        )
        _require_min_int(
            proto.get("multi_lab_replication_min_labs"),
            MIN_REPLICATION_LABS,
            f"experimental_protocols[{proto_id}].multi_lab_replication_min_labs",
        )

        proto_locks = _require_dict(
            proto.get("epistemic_locks"),
            f"experimental_protocols[{proto_id}].epistemic_locks",
        )
        for lock_key, expected_val in REQUIRED_MATRIX_EPISTEMIC_LOCKS.items():
            if proto_locks.get(lock_key) != expected_val:
                _fail(
                    f"experimental_protocols[{proto_id}].epistemic_locks.{lock_key} deve ser "
                    f"{expected_val!r}; obtido {proto_locks.get(lock_key)!r}."
                )

        invs = _require_non_empty_str_list(
            proto.get("invariants_enforced"),
            f"experimental_protocols[{proto_id}].invariants_enforced",
        )
        if not set(REQUIRED_MATRIX_INVARIANTS).issubset(set(invs)):
            missing_invs = sorted(set(REQUIRED_MATRIX_INVARIANTS) - set(invs))
            _fail(f"experimental_protocols[{proto_id}].invariants_enforced sem {missing_invs}.")

    if seen_protocols != set(EXPECTED_PROTOCOL_IDS):
        missing_protos = sorted(set(EXPECTED_PROTOCOL_IDS) - seen_protocols)
        _fail(f"protocolos experimentais ausentes na matriz: {missing_protos}.")

    if covered_subdomains_by_protocols != set(EXPECTED_SUBDOMAIN_IDS):
        uncovered = sorted(set(EXPECTED_SUBDOMAIN_IDS) - covered_subdomains_by_protocols)
        _fail(f"subdomínios sem cobertura por nenhum protocolo experimental: {uncovered}.")

    # Validação dos 8 experimentos normativos D02 (QNB-BENCH-01..QNB-BENCH-08)
    experiments = _require_list(root.get("experiments"), "$.experiments")
    if len(experiments) != len(EXPECTED_EXPERIMENT_IDS):
        _fail(
            f"$.experiments deve conter exatamente {len(EXPECTED_EXPERIMENT_IDS)} entradas "
            f"(QNB-BENCH-01..QNB-BENCH-08); obtido {len(experiments)}."
        )

    seen_ids: list[str] = []
    seen_keys: set[str] = set()
    for idx, raw_exp in enumerate(experiments):
        exp_path = f"$.experiments[{idx}]"
        exp = _require_dict(raw_exp, exp_path)
        exp_id = _require_non_empty_str(exp.get("experiment_id"), f"{exp_path}.experiment_id")
        if exp_id in seen_ids:
            _fail(f"experiment_id duplicado: {exp_id!r}.")
        if exp_id in EXPECTED_SUBDOMAIN_NAMES:
            _fail(
                f"colisão semântica proibida: {exp_path}.experiment_id ({exp_id!r}) não pode "
                "reutilizar namespace de subdomains (QNB-01..QNB-08)."
            )
        seen_ids.append(exp_id)

        exp_subdomain_id = _require_non_empty_str(
            exp.get("subdomain_id"), f"{exp_path}.subdomain_id"
        )
        if exp_subdomain_id not in EXPECTED_SUBDOMAIN_NAMES:
            _fail(
                f"{exp_path}.subdomain_id inválido: {exp_subdomain_id!r}; esperado um de "
                f"{list(EXPECTED_SUBDOMAIN_IDS)}."
            )

        entry_key = _require_non_empty_str(exp.get("entry_key"), f"{exp_path}.entry_key")
        if entry_key in seen_keys:
            _fail(f"entry_key duplicado: {entry_key!r}.")
        seen_keys.add(entry_key)

        _require_non_empty_str(exp.get("title"), f"{exp_path}.title")
        _require_non_empty_str(exp.get("physical_domain"), f"{exp_path}.physical_domain")
        if exp.get("domain_profile_ref") != EXPECTED_DOMAIN_PROFILE_REF:
            _fail(f"{exp_path}.domain_profile_ref deve ser {EXPECTED_DOMAIN_PROFILE_REF!r}.")

        extensions = _require_list(
            exp.get("target_reality_extensions"), f"{exp_path}.target_reality_extensions"
        )
        if not extensions or not set(extensions).issubset(ALLOWED_TARGET_EXTENSIONS):
            _fail(
                f"{exp_path}.target_reality_extensions deve ser subconjunto não vazio de "
                f"{sorted(ALLOWED_TARGET_EXTENSIONS)}."
            )

        exp_locks = _require_dict(exp.get("epistemic_locks"), f"{exp_path}.epistemic_locks")
        for flag in FORBIDDEN_PROMOTION_FLAGS:
            _require_bool(exp_locks.get(flag), False, f"{exp_path}.epistemic_locks.{flag}")
        _require_bool(
            exp_locks.get("promotion_blocked"),
            True,
            f"{exp_path}.epistemic_locks.promotion_blocked",
        )

        _validate_d02_profile(
            exp.get("d02_physical_statistical_profile"),
            f"{exp_path}.d02_physical_statistical_profile",
        )
        _validate_classical_null_models(
            exp.get("classical_null_models"), exp_id, f"{exp_path}.classical_null_models"
        )
        _validate_non_equivalence_to_entanglement(
            exp.get("non_equivalence_to_entanglement"),
            f"{exp_path}.non_equivalence_to_entanglement",
        )
        _validate_multi_lab_replication(
            exp.get("multi_lab_replication"), f"{exp_path}.multi_lab_replication"
        )

        inv_refs = _require_list(exp.get("invariant_refs"), f"{exp_path}.invariant_refs")
        if set(inv_refs) != set(EXPECTED_INVARIANTS):
            _fail(
                f"{exp_path}.invariant_refs deve referenciar exatamente QNB-I01..QNB-I08; "
                f"obtido {inv_refs!r}."
            )
        _require_non_empty_str(exp.get("epistemic_boundary"), f"{exp_path}.epistemic_boundary")

    if tuple(seen_ids) != EXPECTED_EXPERIMENT_IDS:
        _fail(
            f"$.experiments deve listar exatamente {list(EXPECTED_EXPERIMENT_IDS)} em ordem "
            f"canônica; obtido {seen_ids!r}."
        )


def validate_experiment_matrix(
    matrix: dict[str, Any],
    *,
    raw_text: str | None = None,
    repo_root: Path = REPO_ROOT_DEFAULT,
    evidence_schema: dict[str, Any] | None = None,
    provenance_schema: dict[str, Any] | None = None,
) -> list[Violation]:
    """Executa `validate_aaca_qnb_experiment_matrix` e devolve violações estruturadas."""
    try:
        validate_aaca_qnb_experiment_matrix(
            matrix,
            raw_text=raw_text,
            repo_root=repo_root,
            evidence_schema=evidence_schema,
            provenance_schema=provenance_schema,
        )
    except ValueError as exc:
        return [Violation("QNB_EXPERIMENT_MATRIX_VIOLATION", str(exc))]
    return []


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
    repo_root: Path = REPO_ROOT_DEFAULT,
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

    # Testes negativos de mutação da matriz experimental AACA-QNB-EXPERIMENT-MATRIX-v0.1 e aderência cruzada
    matrix_mutation_count = 0
    if experiment_matrix is not None:
        matrix_negative_cases: tuple[
            tuple[str, Callable[[dict[str, Any], dict[str, Any]], None]], ...
        ] = (
            (
                "matrix_normative_spec_frozen",
                lambda m, _s: m["normative_state"].__setitem__("SPECIFICATION", "FROZEN"),
            ),
            (
                "matrix_epistemic_lock_architecture_freeze",
                lambda m, _s: m["epistemic_locks"].__setitem__("ARCHITECTURE_FREEZE", "AUTHORIZED"),
            ),
            (
                "matrix_missing_subdomain",
                lambda m, _s: m["subdomains"].pop() and None,
            ),
            (
                "matrix_protocol_empty_classical_nulls",
                lambda m, _s: m["experimental_protocols"][0].__setitem__(
                    "classical_null_models_required", []
                ),
            ),
            (
                "matrix_missing_experiment",
                lambda m, _s: m["experiments"].pop(0) and None,
            ),
            (
                "matrix_single_lab_replication",
                lambda m, _s: m["epistemic_locks"].__setitem__("multi_lab_replication_min_labs", 1),
            ),
            (
                "matrix_experiment_single_lab_replication",
                lambda m, _s: m["experiments"][0]["multi_lab_replication"].__setitem__(
                    "min_independent_labs", 1
                ),
            ),
            (
                "matrix_d04_agi_core_dependency",
                lambda m, _s: m["aaca_integration_mapping"]["D04"].__setitem__(
                    "agi_core_depends_on_qnb", True
                ),
            ),
            (
                "matrix_tampered_evidence_schema_ref",
                lambda m, _s: m["immutable_contract_refs"].__setitem__(
                    "aaca_qnb_evidence_contract_id",
                    "https://arkhe.computer/schemas/aaca-qnb/v1/WRONG.schema.json",
                ),
            ),
            (
                "matrix_cross_adherence_drifted_e1_enum",
                lambda _m, s: s["properties"]["phenomenon_status"].__setitem__(
                    "enum",
                    [v for v in s["properties"]["phenomenon_status"]["enum"] if v != "NOT_TESTED"],
                ),
            ),
            (
                "matrix_cross_adherence_missing_subdomain_enum",
                lambda _m, s: s["properties"].pop("subdomain_id") and None,
            ),
        )
        for label, mutator in matrix_negative_cases:
            mutated_matrix = copy.deepcopy(experiment_matrix)
            mutated_schema = copy.deepcopy(evidence_schema)
            mutator(mutated_matrix, mutated_schema)
            matrix_mutation_count += 1
            if not validate_experiment_matrix(
                mutated_matrix,
                repo_root=repo_root,
                evidence_schema=mutated_schema,
                provenance_schema=provenance_schema,
            ):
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
            "e a matriz experimental AACA-QNB-EXPERIMENT-MATRIX-v0.1.json."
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

        matrix_path = repo_root / EXPERIMENT_MATRIX_REL
        experiment_matrix, matrix_sha = load_strict_json_file(matrix_path)
        matrix_jcs_sha256 = compute_jcs_sha256(experiment_matrix)
        artifacts_meta.append(
            {
                "matrix_jcs_sha256": matrix_jcs_sha256,
                "path": EXPERIMENT_MATRIX_REL.as_posix(),
                "sha256": matrix_sha,
            }
        )
        matrix_raw_text = matrix_path.read_text(encoding="utf-8")
        matrix_violations = validate_experiment_matrix(
            experiment_matrix,
            raw_text=matrix_raw_text,
            repo_root=repo_root,
            evidence_schema=evidence_schema,
            provenance_schema=provenance_schema,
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
                repo_root=repo_root,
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
